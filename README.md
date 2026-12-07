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
