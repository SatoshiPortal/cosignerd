# \SessionApi

All URIs are relative to *http://localhost*

Method | HTTP request | Description
------------- | ------------- | -------------
[**abort**](SessionApi.md#abort) | **DELETE** /api/v1/session/{session_pubkey} | End a session that is no longer needed
[**cosign**](SessionApi.md#cosign) | **POST** /api/v1/session/{session_pubkey}/cosign | Produce the partial signatures, delete the key and attest
[**create_session**](SessionApi.md#create_session) | **POST** /api/v1/session | Start a new cosigning session
[**limits**](SessionApi.md#limits) | **GET** /api/v1/limits | What one session may ask of this cosigner
[**status**](SessionApi.md#status) | **GET** /api/v1/session/{session_pubkey} | Session state and, once signed, the attestations



## abort

> abort(session_pubkey)
End a session that is no longer needed

A session that has not signed is forgotten now rather than when `session_ttl` runs out: its ephemeral key and nonces are deleted, it no longer counts toward `max_sessions`, and a cosign request or status for it is answered 404 like one for a session that does not exist. A `signed` session stays signed and still answers its cosign request again, and one that is signing a cosign request when this call arrives finishes that.  Only the coordinator that opened the session can end it. Ending a session that already ended, that does not exist, or that another coordinator opened succeeds and changes nothing, so the call can be repeated.  The `snot-coordinator` header signs the request with an empty body.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**session_pubkey** | **String** | The session's ephemeral public key, from `SessionCreated`. | [required] |

### Return type

 (empty response body)

### Authorization

[coordinator](../README.md#coordinator)

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## cosign

> models::CosignResponse cosign(session_pubkey, cosign_request)
Produce the partial signatures, delete the key and attest

Only taproot key-spend is supported. Every `sigs` entry names an input of one of the `transactions`, its prevouts, and the complete MuSig2 signer set for it. The cosigner computes the sighash and refuses a request in which one outpoint is spent by two signatures, or which carries a transaction no entry signs for.  MuSig2 partial signing needs the aggregate key and the aggregate nonce. Both depend on every participant and the cosigner only knows itself, so each entry carries `pubkeys`, the complete list of keys in the aggregate in aggregation order, and `agg_nonce`, the sum of every signer's public nonce as the nonce aggregator of BIP327 computes it. The cosigner does not sort. If the caller sorts keys before aggregating, it sends them sorted.  The session returned `nonces` at creation. `sigs[i]` signs with `nonces[i]`. For every `i` in `0..sigs.len()` the cosigner requires:  1. `sigs.len() <= nonces.len()`; unused nonces at the tail are never signed with 2. exactly one `j` with `sigs[i].pubkeys[j] == session_pubkey` 3. the prevout of the signed input, `sigs[i].prevouts[sigs[i].input_index]`, is the taproot output `OP_1 <key>` of the aggregate of `sigs[i].pubkeys` tweaked as `sigs[i].tweak` says, which is the key the signature is for  and then signs sighash `i` with secret nonce `i` against `sigs[i].agg_nonce`. Any rule broken gives 400. Rule 3 catches a signer set, a key order or a tweak other than the one the output was made with; the prevouts of inputs the request does not sign for are not looked at.  The cosigner cannot verify the aggregate nonce. An aggregate that leaves out nonce `i` yields a partial signature that will not aggregate into a valid signature, so nothing can be spent with it.  After this call the ephemeral secret is gone and the session is `signed`. The response carries the partial signatures, in the order of `sigs`, and one attestation per distinct taproot output key signed under. The same request returns the same answer again for as long as the session lives, so a caller on a flaky network can keep asking. Any other request gives 409; after the session expired, 404.  The header and the session are checked before the body is read: a missing or malformed header or a time too far off gives 401, a session that does not exist or that the coordinator named in the header did not open gives 404, one that ended gives 409. The signature covers the body, so a bad one gives 401 once it is read. A body above the operator's `max_cosign_body_bytes` (default 64 MiB) gives 413.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**session_pubkey** | **String** | The session's ephemeral public key, from `SessionCreated`. | [required] |
**cosign_request** | [**CosignRequest**](CosignRequest.md) |  | [required] |

### Return type

[**models::CosignResponse**](CosignResponse.md)

### Authorization

[coordinator](../README.md#coordinator)

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## create_session

> models::SessionCreated create_session(create_session)
Start a new cosigning session

The cosigner returns `session_pubkey`, a fresh ephemeral key, and `nb_nonces` MuSig2 public nonces.  The caller supplies `nb_nonces` and must make sure it has enough nonces for its session: `sigs[i]` of the cosign request signs with nonce `i`, and a request with more sigs than nonces is refused. Fewer is fine, the rest go unused. An empty body or `null` means one nonce. The most nonces a session may ask for is the operator's `max_nonces` (default 21845).  The session belongs to the coordinator key that signed this request. Only that key can cosign with it.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**create_session** | Option<[**CreateSession**](CreateSession.md)> |  |  |

### Return type

[**models::SessionCreated**](SessionCreated.md)

### Authorization

[coordinator](../README.md#coordinator)

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## limits

> models::SessionLimits limits()
What one session may ask of this cosigner

Signed like the calls that open and use a session, so a coordinator learns whether it is served and whether its requests fit before it opens one.

### Parameters

This endpoint does not need any parameter.

### Return type

[**models::SessionLimits**](SessionLimits.md)

### Authorization

[coordinator](../README.md#coordinator)

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## status

> models::SessionStatus status(session_pubkey)
Session state and, once signed, the attestations

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**session_pubkey** | **String** | The session's ephemeral public key, from `SessionCreated`. | [required] |

### Return type

[**models::SessionStatus**](SessionStatus.md)

### Authorization

No authorization required

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

