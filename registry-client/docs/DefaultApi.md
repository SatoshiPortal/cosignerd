# \DefaultApi

All URIs are relative to *http://localhost*

Method | HTTP request | Description
------------- | ------------- | -------------
[**list_cosigners**](DefaultApi.md#list_cosigners) | **GET** /api/v1/cosigner | List cosigners
[**register_cosigner**](DefaultApi.md#register_cosigner) | **POST** /api/v1/cosigner | Register a cosigner, or refresh an existing registration
[**verify_attestation**](DefaultApi.md#verify_attestation) | **POST** /api/v1/attestation/verify | Check a SNOT attestation against the registry



## list_cosigners

> models::CosignerPage list_cosigners(domain, pubkey, limit, cursor)
List cosigners

Sorted by domain, then pubkey. Pages are keyset based: pass the previous page's `next_cursor` as `cursor` to continue, until `next_cursor` is null.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**domain** | Option<**String**> | Only this domain, normalised like a registration. |  |
**pubkey** | Option<**String**> | Only this pubkey. |  |
**limit** | Option<**i64**> | Page size. Values outside the range are clamped. |  |[default to 100]
**cursor** | Option<**String**> | Opaque token from the previous page's `next_cursor`. |  |

### Return type

[**models::CosignerPage**](CosignerPage.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## register_cosigner

> models::Cosigner register_cosigner(register_request)
Register a cosigner, or refresh an existing registration

The registry fetches the well-known file and runs the challenge itself before storing anything. A repeat registration of the same pubkey keeps `registered_at`, updates `domain` and `updated_at`, and counts as a fresh health check.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**register_request** | [**RegisterRequest**](RegisterRequest.md) |  | [required] |

### Return type

[**models::Cosigner**](Cosigner.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## verify_attestation

> models::AttestationVerdict verify_attestation(verify_attestation)
Check a SNOT attestation against the registry

Two independent checks, reported separately: the signature verifies against the attestation's `cosigner_pubkey`, and that key is a registered cosigner. `valid` is true only when both pass. The returned cosigner record names the domain. The registry does not know which taproot output key a caller expects; compare it yourself.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**verify_attestation** | [**VerifyAttestation**](VerifyAttestation.md) |  | [required] |

### Return type

[**models::AttestationVerdict**](AttestationVerdict.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

