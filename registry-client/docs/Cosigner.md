# Cosigner

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**checked_at** | Option<**chrono::DateTime<chrono::FixedOffset>**> |  | [optional]
**domain** | **String** |  | 
**healthy** | Option<**bool**> | Result of the registry's last health check: the domain still publishes the registered pubkey and the cosigner behind it answers a challenge with it. None until the first check. | [optional]
**pubkey** | **String** | Compressed secp256k1 public key, 33 bytes as hex. | 
**registered_at** | **chrono::DateTime<chrono::FixedOffset>** |  | 
**updated_at** | **chrono::DateTime<chrono::FixedOffset>** | Last successful registration of this pubkey. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


