# SigSpec

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**agg_nonce** | **String** | For `sigs[i]` it includes nonce `i` of the session. | 
**input_index** | **i32** | Index of the signed input in that transaction. | 
**prevouts** | [**Vec<models::TxOut>**](TxOut.md) | One per input of the transaction, in input order. | 
**pubkeys** | **Vec<String>** | Every key in the aggregate, in aggregation order, including the session's ephemeral key. | 
**sighash_type** | Option<[**models::SighashType**](SighashType.md)> | `default` when omitted. | [optional]
**tweak** | Option<[**models::Tweak**](Tweak.md)> | `none` when omitted. | [optional]
**tx_index** | **i32** | Index into `transactions`. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


