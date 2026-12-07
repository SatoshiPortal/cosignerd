# VerifyAttestation

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**attestation** | **String** | A cosigner's BIP340 signature, by its identity key, over the tagged hash `snot/attestation/output-key/v1` of a 32 byte x-only taproot output key. It says that one of the keys aggregated into that output key was the ephemeral key of one of the cosigner's sessions, that the key signed only what the session asked for, and that it is deleted. Nothing beyond what was presigned can spend through the key path of that output key.  Hex of `version(1) || cosigner_pubkey(33) || taproot_output_key(32) || signature(64)`, version 1. Tagged hashes are BIP340's, `SHA256(SHA256(tag) || SHA256(tag) || data)`. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


