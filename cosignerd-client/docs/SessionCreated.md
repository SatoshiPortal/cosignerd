# SessionCreated

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**nonces** | **Vec<String>** | `nb_nonces` MuSig2 public nonces. Nonce `i` signs `sigs[i]` of the cosign request. | 
**refresh_v1** | Option<[**models::RefreshCommitment**](RefreshCommitment.md)> | Present when the request included refresh_v1. | [optional]
**session_pubkey** | **String** | The session's ephemeral key, deleted once the session signed or ended. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


