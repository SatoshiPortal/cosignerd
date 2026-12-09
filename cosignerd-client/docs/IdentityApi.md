# \IdentityApi

All URIs are relative to *http://localhost*

Method | HTTP request | Description
------------- | ------------- | -------------
[**challenge**](IdentityApi.md#challenge) | **POST** /api/v1/challenge | Prove control of the identity key
[**info**](IdentityApi.md#info) | **GET** /api/v1/info | Domain and identity key of this cosigner
[**well_known**](IdentityApi.md#well_known) | **GET** /.well-known/snot | Proof that this domain belongs to a SNOT cosigner



## challenge

> models::ChallengeResponse challenge(challenge_request)
Prove control of the identity key

Verifies that the cosigner holds the private key. The answer is a BIP340 signature by the identity key over the tagged hash `snot/challenge/v1` of the domain, as a string, and the 32 byte challenge (the top defines tagged hashes and strings). Verify it against `cosigner_pubkey` in `/.well-known/snot`, the domain you connected to and the challenge you sent. The domain is part of the message, so an answer from one domain cannot be replayed for another. The registry uses this when a cosigner registers.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**challenge_request** | [**ChallengeRequest**](ChallengeRequest.md) |  | [required] |

### Return type

[**models::ChallengeResponse**](ChallengeResponse.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## info

> models::Info info()
Domain and identity key of this cosigner

### Parameters

This endpoint does not need any parameter.

### Return type

[**models::Info**](Info.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## well_known

> models::Info well_known()
Proof that this domain belongs to a SNOT cosigner

The registry fetches this file over https, so serving it shows control of the domain. `cosigner_pubkey` is the public half of the cosigner's identity key, which signs attestations and answers challenges. All cosigning happens with the sessions' ephemeral keys, never with the identity key.

### Parameters

This endpoint does not need any parameter.

### Return type

[**models::Info**](Info.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

