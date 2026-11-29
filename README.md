# didx509cpp

A header-only C++ library for verification of [did:x509](https://github.com/microsoft/did-x509) identifiers.
The method is [registered within the W3C DID Extensions registry](https://github.com/w3c/did-extensions/blob/main/methods/x509.json) and listed in the [W3C DID Extensions Methods registry](https://www.w3.org/TR/did-extensions-methods/).

[![Continuous Integration](https://github.com/microsoft/didx509cpp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/microsoft/didx509cpp/actions/workflows/ci.yml) [![CodeQL](https://github.com/microsoft/didx509cpp/actions/workflows/codeql-analysis.yml/badge.svg?branch=main)](https://github.com/microsoft/didx509cpp/actions/workflows/codeql-analysis.yml)

## Requirements

- C++20.
- OpenSSL 3.3 or newer, including development headers and `libcrypto`.
  Older OpenSSL versions are not supported.
- CMake 3.18 or newer for CMake-based builds.

For a non-system OpenSSL installation, pass `-DOPENSSL_ROOT_DIR=<prefix>` when
configuring CMake.

## Usage

```cpp
#include <didx509cpp.h>

std::string pem_chain = ...;
std::string did = "did:x509:0:sha256:WE4P5dd8DnLHSkyHaIjhp4udlkF9LqoKwCvu9gl38jk::eku:1.3.6.1.4.1.311.10.3.13";

try {
    std::string doc = resolve(pem_chain, did);
} catch (...)
{...}
    
// Or when resolving a historical did, for example for audit purposes
    
try {
    std::string doc = resolve(pem_chain, did, true /* Ignore time */));
} catch (...)
{...}
```

## Fulcio identities

The method-version-`0` `fulcio` predicate selects a registered standalone
Fulcio extension on the leaf certificate. For Issuer V2 (`1.3.6.1.4.1.57264.1.8`),
use the full percent-encoded issuer, including its scheme:

```text
::fulcio:issuer:https%3A%2F%2Ftoken.actions.githubusercontent.com
```

All 17 [registered fields](https://github.com/microsoft/did-x509/blob/main/specification.md#standalone-fulcio-extension-registry)
are supported, including source/build metadata, `deployment-environment`, and
`token-subject`. Each predicate requires exactly one literal field and one
nonempty percent-encoded UTF-8 value. Multiple predicates are ANDed.

Fulcio username identities use the registered OtherName type inside the SAN
extension, independently of standalone Fulcio extensions:

```text
::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com
```

The type OID must be literal, and the complete username SAN (`alice!example.com`
here) is compared exactly, not reconstructed from `token-subject`. Scalar values
are decoded once, without case folding, URI rewriting, or Unicode normalization.

The existing `fulcio-issuer` predicate still selects only the legacy raw UTF-8
extension `.1`, with `https://` omitted from the predicate value. It never falls
back to `.8`, and `fulcio:issuer` never falls back to `.1`. DID URL fragments
are excluded from predicate matching and document IDs; percent-escape spelling
in the DID is preserved.
DID URL paths and queries are rejected. Slash and question-mark characters in
identity values must be percent-encoded; they remain permitted inside fragments.
All scalar predicates, including existing SAN, subject, and legacy issuer forms,
require nonempty, correctly percent-encoded UTF-8 values. The `eku` predicate
value must be a canonical dotted-decimal OID. Subject names that repeat an
attribute type are not supported by the specification's certificate model and
are rejected rather than matched against any one of their values.

Registered OtherName values and standalone `.8`-`.24` extensions require a
complete, minimally encoded DER UTF8String. Malformed or unsupported SAN entries
fail resolution even when unselected or present on a CA certificate. Standalone
Fulcio extensions must be noncritical; normal certificate path validation is not
bypassed.

A standalone Fulcio extension is examined only when a predicate selects it, and
only on the leaf certificate: `fulcio-issuer` selects `.1`, and `fulcio:<field>`
selects the extension registered for that field. Resolution fails if a selected
extension is absent, repeated, or malformed. Those that are not selected, and
those of CA certificates, are ignored unless they are critical.

Email, DNS, and URI SANs must contain valid ASCII IA5Strings. The supplied
certificates must match the verified leaf-first chain exactly, so path building
cannot silently discard malformed or duplicate evidence.

## DID document shape

Resolution produces the DID document defined by the specification: the
`@context` is `https://www.w3.org/ns/cid/v1`, the single verification method
`<DID>#0` has type `JsonWebKey`, and verification relationships are derived
from the leaf certificate's Key Usage as described below. This only affects
callers of `resolve()` that read `@context` or `type` from the document, which
previously used `JsonWebKey2020` with the DID Core and JWS 2020 contexts. The
JWK itself, and therefore `resolve_jwk()`, is unchanged.

## Supported public keys

The resolver exports RSA, EC (P-256, P-384, and P-521), and Ed25519 public keys.
Ed25519 keys are exported as an
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037) JWK with `kty: "OKP"`,
`crv: "Ed25519"`, and the base64url-encoded 32-byte public key in `x`. The
encoding must be canonical per
[RFC 8032 section 5.1.3](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3):
a key whose y-coordinate is not less than the field prime is rejected, even
though OpenSSL accepts it.

Ed25519 keys are signing-only: the DID document includes `authentication` and
`assertionMethod`, never `keyAgreement`. If the leaf certificate has a Key
Usage extension, it must include `digitalSignature` and, following
[RFC 8410 section 5](https://www.rfc-editor.org/rfc/rfc8410#section-5), must
not include `keyAgreement`, `keyEncipherment`, `dataEncipherment`,
`encipherOnly`, or `decipherOnly`. Without Key Usage, the key is still treated
as signing-only.

RSA and EC keys include `authentication` and `assertionMethod` when Key Usage
is absent or includes `digitalSignature`, and `keyAgreement` when Key Usage is
absent or includes `keyAgreement`. A Key Usage extension with neither is
rejected.

## Caching signature checks

Services that resolve many chains sharing the same roots and intermediates can
pass a `didx509::SignatureCache` to `resolve()`, `resolve_jwk()` or
`resolve_chain()`, so that each of those certificates' signatures is checked
once rather than on every resolution.

`didx509::FixedCapacitySignatureCache` is one that holds at most the number of
entries it is constructed with:

```cpp
thread_local didx509::FixedCapacitySignatureCache cache(1024);
std::string doc = resolve(pem_chain, did, false, &cache);
```

It takes no lock, so it must not be shared between threads: give each thread
its own, as above. Each then checks a signature the first time it sees it. An
entry takes 72 bytes, all allocated when the cache is constructed, which for a
`thread_local` variable is when a thread first uses it. By default only issuer
signatures (`depth > 0`) are cached, so one-off leaf certificates do not evict
issuers, waste key hashes on leaves, or create a timing side-channel showing
whether a specific leaf was seen before. Pass `cache_leaves = true` as the
second constructor argument if the same leaf certificates are verified
repeatedly and leaf-presence timing is not sensitive. As the cache fills up, a
new entry replaces one that was not used recently (from a bucket chosen with a
per-instance random seed), whose signature is then checked again if it is seen
again. A capacity of two to four times the number of roots and intermediates in
regular use is enough when caching issuers only (or about eight times if
`cache_leaves` is enabled).

An entry is only recorded for a signature that was verified, under a key made
of the SHA-256 digests of the certificate's DER encoding and of its issuer's
SubjectPublicKeyInfo, so it only ever applies to that certificate checked with
that key. Every other check, including Key Usage, validity periods, name
constraints, and the trust anchor's self-signature on first use, is still made
on every resolution. Without a cache, resolution is unchanged.

Other caches can be written by deriving from `didx509::SignatureCache`:

```cpp
class MyCache : public didx509::SignatureCache
{
public:
  bool contains(const Key& key) noexcept override;
  void insert(const Key& key, int depth) noexcept override;
};
```

`depth` is that of the certificate, 0 for the leaf, so that a cache can choose
not to record leaves it does not expect to see again (and can override
`should_cache(int depth)` to avoid hashing keys for depths it ignores).
`contains()` must only return true for a key that was given to `insert()`,
compared in full, because a signature it reports as recorded is not checked.
Keep caches in-process: do not back them with untrusted storage or persist
entries across process restarts or OpenSSL configuration changes (call
`clear()` if algorithm policy changes at runtime). The implementation decides
how entries are stored, bounded and evicted, and must be safe to call
concurrently if shared between threads. Its methods are called from within
OpenSSL and must not throw.

## Third-party notices

The verification step used with a signature cache is adapted from OpenSSL,
under the Apache License 2.0. See
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt), which must be kept with
`didx509cpp.h` when it is redistributed.

## Contributing

To run clang-tidy locally, configure with Clang 18 and enable the opt-in
target:

```bash
cmake -S . -B build/clang-tidy \
  -DCMAKE_CXX_COMPILER=clang++-18 \
  -DCLANG_TIDY=ON \
  -DTESTS=ON
cmake --build build/clang-tidy --target clang-tidy
```

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit https://cla.opensource.microsoft.com.

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.

## Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft
trademarks or logos is subject to and must follow
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship.
Any use of third-party trademarks or logos are subject to those third-party's policies.
