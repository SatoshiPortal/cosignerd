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

## Running a cosigner

A cosigner needs a domain, TLS in front of it and a PostgreSQL database. The
cosigner itself speaks plain HTTP.

Write a config file from `cosignerd/cosignerd.default.toml`, then create the
cosigner. This sets up the database and writes a fresh identity key and
`.well-known/snot` into `data_dir`. It refuses to run twice, since a new key
would be a new cosigner:

```sh
cosignerd -C cosignerd.toml create
```

Start it:

```sh
cosignerd -C cosignerd.toml start
```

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
