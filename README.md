# SNOT: Sign No Outpoint Twice

SNOT emulates covenants with cosigners. It stands in for `OP_CTV` [1] and
enables what `OP_CTV` enables: congestion control [2], vaults [3], delegated
rounds in the Ark protocol [4], and more.

Bitcoin script has no primitive (yet) that lets a transaction commit to the
next one. That is exactly what `OP_CTV`, or `OP_TEMPLATEHASH` with `OP_CSFS`,
offers.

`OP_CTV` can be emulated with a deleted-key covenant. If I want `tx_a` to
commit to `tx_b`, I create `tx_a` with an output locked by an ephemeral key
`E`, sign `tx_b` with `E`, and delete `E`. Once `E` is gone, no conflicting
signature can exist.

There is one problem. I cannot prove to the outside world that I deleted `E`.

SNOT resolves this with cosigners. The procedure is the same, but instead of
one ephemeral key, every cosigner provides its own ephemeral key, cosigns the
transaction and deletes its key at the end. If a single cosigner was honest,
no conflicting transaction can be signed. Each cosigner then produces an
attestation that it will never sign another spend of that outpoint.

With attestations from several reputable cosigners I can convince others that
no conflicting transaction can exist. The guarantee holds if only one of them
was honest.

## Architecture

There are two components.

`cosignerd` runs a cosigner. Its API hands out ephemeral keys and takes
part in the signing ceremony with them.

`registryd` keeps a list of cosigners. A client asks it for cosigners
willing to cosign. Every cosigner is tied to a domain name: it serves
`https://<domain>/.well-known/snot`, which names its key, and the registry
checks that file before it lists the cosigner and keeps checking it after,
together with a challenge to the cosigner itself. A cosigner the registry has
seen failing its checks for `max_unhealthy_duration` (default 7 days) is
dropped from the list. Time in which the registry was stopped, or in which no
cosigner passed a check, does not count.

Both serve their OpenAPI spec at `/api-docs/openapi.json`. The Rust clients
`snot-cosignerd-client` and `snot-registry-client` are generated from those
specs with `just generate-static-files` and use the `snot-protocol` and
`snot-registry` types. `snot_cosignerd_client::coordinator::CoordinatorAuth`
signs every request, which every cosigner asks of its coordinators. Build the
HTTP client with `CoordinatorAuth::client`: a cosigner is somebody else's
server, and that client follows none of its redirects and gives up on it
after a timeout.

Domain names are there to make sybil attacks expensive. In a sybil attack one
party runs many cosigners and ends up being the whole set, so "one honest
cosigner" means nothing.

## Protocol

A coordinator, for example an Ark server signing a round, runs one session
with every cosigner it uses:

1. `GET /api/v1/limits` tells it whether a session of the size it needs fits.
2. `POST /api/v1/session` with the number of signatures it needs gives a
   fresh ephemeral key, the session key, and one MuSig2 public nonce per
   signature.
3. The coordinator puts the session key into every MuSig2 aggregate the
   cosigner is to sign for, builds the transactions and aggregates every
   signer's nonce.
4. `POST /api/v1/session/{session_pubkey}/cosign` with the transactions and
   one entry per signature: the input, its prevouts, the keys of the
   aggregate in aggregation order, the taproot tweak and the aggregate nonce.
   The cosigner checks that every input spends the output of that aggregate
   and that no outpoint is spent twice, signs, deletes the key and answers
   with the partial signatures and one attestation per output key.
5. A coordinator that gives up on a session ends it with
   `DELETE /api/v1/session/{session_pubkey}`.

An attestation is the cosigner's identity key signing a taproot output key.
It says that one of the keys aggregated into it was a session key of that
cosigner, that the session key signed only what the session was asked to,
and that it is deleted. Someone relying on an output checks that the
attestation's signature verifies, that its `taproot_output_key` is the key
of that output, and that its `cosigner_pubkey` belongs to a cosigner they
trust, for example by its domain in the registry.
`POST /api/v1/attestation/verify` on the registry does the first and looks
up the last.

## Security model

- One honest cosigner is enough. An output key aggregates the session key of
  every cosigner, so once one of them is deleted nothing but what was
  presigned can spend through its key path, whatever the others keep.
  Session keys and nonces only ever live in memory.
- A session signs once. Nonce `i` signs signature `i`, and only the identical
  request gets an answer again. A wrong aggregate nonce only yields a
  signature that does not verify.
- A coordinator can't use another's session. A session key is seen by every
  signer of the aggregate, so it proves nothing; every request carries the
  coordinator's signature, and a session belongs to the key that opened it.
- The registry is discovery only. It never takes part in signing, and an
  attestation is checked against the cosigner's own identity key.
- Cosigners are known by their domain. One honest cosigner is only worth
  something if the cosigners belong to different parties, and a participant
  judges that by who runs their domains.

## Running a cosigner

A cosigner needs a domain and TLS in front of it. It keeps its data, an SQLite
database included, in `data_dir`. The cosigner itself speaks plain HTTP.

Write a config file from `cosignerd/cosignerd.default.toml` and run it:

```sh
cosignerd -C cosignerd.toml
```

The first start makes a fresh identity key, `identity.key` in `data_dir`, and
logs its pubkey. Keep that file: a new key is a new cosigner, which the
registry and clients do not know. To supply the key yourself instead, e.g. from
a secrets manager, point `identity_key_file` at a file holding 32 bytes of hex,
readable only by the cosigner. A key file named that way is never made, so a
missing one stops the cosigner rather than replacing its identity.

Put a TLS proxy on `cosigner.example.com` that forwards `/api/v1` and
`/.well-known/snot` to the cosigner. The registry fetches both over https
and answers a challenge, so the cosigner must be reachable there under
exactly that name.

Register with a registry. Read the cosigner's key from its info endpoint and
hand it to the registry with the domain:

```sh
curl https://cosigner.example.com/api/v1/info      # prints the pubkey
curl -X POST https://registry.example.com/api/v1/cosigner \
  -H 'content-type: application/json' \
  -d '{"pubkey": "<pubkey>", "domain": "cosigner.example.com"}'
```

Sessions expire after `session_ttl` (default 60 seconds) and at most
`max_sessions` (default 1000) are open at once. A session asks for at most
`max_nonces` nonces (default 21845), one per sighash it will sign, and a cosign
request body is at most `max_cosign_body_bytes` (default 64 MiB). All are in
the config file. `/api/v1/limits` reports all but `max_sessions` to
the coordinators it serves, so a coordinator can tell whether its requests fit.

A coordinator signs every request that opens or uses a session, with a key of
its own, in a `snot-coordinator` header; the OpenAPI spec describes the
signature. A session belongs to the key that opened it: no other key can
cosign with it or end it. The session key is not secret, every signer of the
aggregate sees it, so it is the coordinator's signature that keeps a session to
the one who opened it. A coordinator that gives up on a session ends it with
`DELETE /api/v1/session/{session_pubkey}`, and the session and its key are
deleted at once instead of at the end of `session_ttl`.

A cosigner serves only the coordinator keys listed in `coordinators`, and the
list is never published. `allow_any_coordinator = true` serves any key instead;
one of the two is required, so a cosigner is open to anyone only on purpose.

For a Bark refresh, the coordinator can send a `refresh_v1` field with the
genesis block hash and a fresh round attempt ID when it opens a session.
The response includes the nonce digest and a signature from each of the
daemon identity and the one-time session key. The captain checks both against
its pinned identity before it can select the daemon. A successful session
opening reserves nonces until the session expires. It does not guarantee the
daemon will be available when the captain requests signatures.

## Example usage

### A time-locked vault

Vaults are a way to make custody safer. In a time-locked vault your bitcoin
is locked, and to spend it you must first wait a fixed, configurable time.

Physical time-locked vaults are common, and stores that have one advertise
it. Being able to prove the time lock is what makes it useful:

1. An attacker knows a kidnapping will not be quick. With a 7 day time lock
   the attack has to be kept up for 7 days, which makes the attempt less
   likely.
2. An attacker who tortures the victim gains nothing. If the victim can
   convince a reasonable attacker that such a time lock exists, the attacker
   might realize his endeavour is pointless and stop.

## References

1. [BIP 119: OP_CHECKTEMPLATEVERIFY](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki)
2. [Congestion control with OP_CTV](https://utxos.org/uses/scaling/)
3. [A simple CTV vault](https://github.com/jamesob/simple-ctv-vault)
4. [The Ark protocol](https://ark-protocol.org)
