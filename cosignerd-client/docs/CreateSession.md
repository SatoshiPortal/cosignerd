# CreateSession

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**nb_nonces** | Option<**i32**> | How many sighashes this session may sign at most, capped at the cosigner's `max_nonces`. | [optional][default to 1]
**refresh_v1** | Option<[**models::RefreshAttempt**](RefreshAttempt.md)> | Request a portable commitment to this particular refresh attempt. | [optional]

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


