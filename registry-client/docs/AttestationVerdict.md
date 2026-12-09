# AttestationVerdict

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**cosigner** | Option<[**models::Cosigner**](Cosigner.md)> |  | [optional]
**registered** | **bool** | `cosigner_pubkey` is a registered cosigner. | 
**signature_valid** | **bool** | The signature verifies against `cosigner_pubkey` over the attestation's own fields. | 
**valid** | **bool** | Both checks passed. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


