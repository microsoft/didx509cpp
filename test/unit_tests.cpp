// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "didx509cpp.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/ossl_typ.h>
#include <openssl/pem.h>
#include <openssl/safestack.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_MAJOR >= 3
#  include <openssl/types.h>
#endif

#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest.h>
#include <json.hpp>

using namespace didx509;

namespace
{
std::string& test_data_dir()
{
  static std::string path = "../test/test-data";
  return path;
}

std::string load_test_data(const std::string& path)
{
  std::ifstream const t(test_data_dir() + "/" + path);
  if (!t.good())
  {
    throw std::runtime_error(std::string("could not open ") + path);
  }
  std::stringstream ss;
  ss << t.rdbuf();
  return ss.str();
}

std::string load_certificate_chain(const std::string& path)
{
  return load_test_data(path);
}

std::vector<std::string> split_x509_cert_bundle(
  const std::string_view& pem)
{
  std::string const separator("-----END CERTIFICATE-----");
  std::vector<std::string> pems;
  size_t separator_end = 0;
  auto next_separator_start = pem.find(separator);
  while (next_separator_start != std::string_view::npos)
  {
    // Trim whitespace between certificates
    while (separator_end < next_separator_start &&
            (std::isspace(pem[separator_end]) != 0))
    {
      ++separator_end;
    }
    pems.emplace_back(pem.substr(
      separator_end,
      (next_separator_start - separator_end) + separator.size()));
    separator_end = next_separator_start + separator.size();
    next_separator_start = pem.find(separator, separator_end);
  }
  return pems;
}

void test_resolve_success(const std::string& chain, const std::string& did)
{
  const auto document_id = did.substr(0, did.find('#'));
  std::string did_doc;
  REQUIRE_NOTHROW(did_doc = resolve(chain, did, true));
  // Verify that resolved DID document is valid JSON
  nlohmann::json doc;
  REQUIRE_NOTHROW(doc = nlohmann::json::parse(did_doc));
  CHECK(doc["@context"] == "https://www.w3.org/ns/cid/v1");
  CHECK(doc["id"] == document_id);
  REQUIRE(doc["verificationMethod"].is_array());
  REQUIRE(doc["verificationMethod"].size() == 1);
  CHECK(doc["verificationMethod"][0]["id"] == document_id + "#0");
  CHECK(doc["verificationMethod"][0]["type"] == "JsonWebKey");
  CHECK(doc["verificationMethod"][0]["controller"] == document_id);
  CHECK(doc["verificationMethod"][0]["publicKeyJwk"].contains("kty"));
  // authentication and assertionMethod are always emitted together, and at
  // least one verification relationship is always present.
  CHECK(doc.contains("authentication") == doc.contains("assertionMethod"));
  CHECK((doc.contains("assertionMethod") || doc.contains("keyAgreement")));
  for (const auto* relationship :
       {"authentication", "assertionMethod", "keyAgreement"})
  {
    if (doc.contains(relationship))
    {
      CHECK(
        doc[relationship] == nlohmann::json::array({document_id + "#0"}));
    }
  }
  
  std::string jwk;
  const auto split_chain = split_x509_cert_bundle(chain);
  const UqSTACK_OF_X509 parsed_chain(split_chain);
  REQUIRE_NOTHROW((void)resolve_chain(parsed_chain, did, true));
  REQUIRE_NOTHROW(jwk = resolve_jwk(split_chain, did, true));
  // Verify that resolved JWK is valid JSON
  nlohmann::json jwk_doc;
  REQUIRE_NOTHROW(jwk_doc = nlohmann::json::parse(jwk));
  CHECK(jwk_doc.contains("kty"));
  CHECK(doc["verificationMethod"][0]["publicKeyJwk"] == jwk_doc);
}

void test_resolve_error(
  const std::string& chain,
  const std::string& did,
  const doctest::String& error_msg)
{
  REQUIRE_THROWS_WITH( // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    resolve(chain, did, true), doctest::Contains(error_msg));
}

void test_resolve_jwk_error(
  const std::vector<std::string>& chain,
  const std::string& did,
  const doctest::String& error_msg)
{
  REQUIRE_THROWS_WITH( // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    resolve_jwk(chain, did, true), doctest::Contains(error_msg));
}

// Clang's path-sensitive analyzer reports false leaks for assertions whose
// doctest diagnostic strings use heap storage: it does not connect the
// allocation in doctest::String's small-string optimization with the matching
// delete in its destructor. Keep suppressions on the reported assertion paths
// rather than disabling the check for the test target.
TEST_CASE("Wrong prefix")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did = "djd:y508:1:abcd::";
  test_resolve_error(chain, did, "unsupported method/prefix");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("Empty chain")
{
  const auto* chain = "";
  const auto* did = "djd:y508:1:abcd::";
  test_resolve_error(chain, did, "no certificate chain");
}

TEST_CASE("Chain of one not-a-cert-but-a-chain")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_jwk_error({chain}, did, "expected exactly one PEM element");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("Invalid input")
{
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_jwk_error({"-----BEGIN CERTIFICATE-----"}, did, "bad end line");
  auto chain = load_certificate_chain("ms-code-signing.pem");
  auto split_chain = split_x509_cert_bundle(chain);
  split_chain[0][42] += 5;
  test_resolve_jwk_error(split_chain, did, "bad base64 decode");
  split_chain[0][42] -= 10;
  test_resolve_jwk_error(split_chain, did, "asn1 encoding routines::too long");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestRootCA")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_success(chain, did);
}

TEST_CASE("TestIntermediateCA")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:VtqHIq_ZQGb_4eRZVHOkhUiSuEOggn1T-32PSu7R4Ys"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_success(chain, did);
}

TEST_CASE("TestInvalidLeafCA")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did = "did:x509:0:sha256:h::subject:CN:Microsoft%20Corporation";
  test_resolve_error(chain, did, "invalid certificate fingerprint");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestInvalidCA")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did = "did:x509:0:sha256:abc::CN:Microsoft%20Corporation";
  test_resolve_error(chain, did, "invalid certificate fingerprint");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestFingerprintAlgorithms")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha384:tg8BQvQznAnlqwHWedNqMSKxsf-_"
    "dDmEB7qsgYP0eamWeA5M5UNdgPQWMtCdWkoz"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_success(chain, did);

  did =
    "did:x509:0:sha512:Lr_EwX4kGmZfVYvMsDil-xCnPgXbVSox4_Dq5IqTyWF9Kklo952md9y82x16FAvphIqromFhlI19tEtOq7sHYw"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_success(chain, did);
}

TEST_CASE("TestUnsupportedFingerprintAlgorithm")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha1:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_error(chain, did, "unsupported fingerprint algorithm");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestMultiplePolicies")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::eku:1.3.6.1.5.5.7.3.3"
    "::eku:1.3.6.1.4.1.311.10.3.21";
  test_resolve_success(chain, did);
}

TEST_CASE("TestSubject")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_success(chain, did);
}

TEST_CASE("TestSubjectWithStateST")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation:ST:Washington";
  test_resolve_success(chain, did);
  chain = load_certificate_chain("ms-test.pem");
  did =
    "did:x509:0:sha256:m9D3z27ZZ1GTkbzUmpWIZ7lVpg8i3luJeEdKL8utgaY"
    "::subject:C:US:ST:Washington:L:Redmond:O:Microsoft%20"
    "Corporation:CN:Code%20Sign%20Test%20%28DO%20NOT%20TRUST%29";
  test_resolve_success(chain, did);
}

TEST_CASE("TestSubjectWithStateS")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation:S:Washington";
  test_resolve_success(chain, did);
  chain = load_certificate_chain("ms-test.pem");
  did =
    "did:x509:0:sha256:m9D3z27ZZ1GTkbzUmpWIZ7lVpg8i3luJeEdKL8utgaY"
    "::subject:C:US:S:Washington:L:Redmond:O:Microsoft%20"
    "Corporation:CN:Code%20Sign%20Test%20%28DO%20NOT%20TRUST%29";
  test_resolve_success(chain, did);
}

TEST_CASE("TestSubjectWithStateSandST")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation:S:Washington:ST:Washington";
  test_resolve_error(chain, did, "duplicate field 'ST'");
  did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation:ST:Washington:S:Washington";
  test_resolve_error(chain, did, "duplicate field 'ST'");
}

TEST_CASE("TestSubjectInvalidName")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:MicrosoftCorporation";
  test_resolve_error(chain, did, "invalid subject key/value");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestSubjectDuplicateField")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation:CN:Microsoft%20Corporation";
  test_resolve_error(chain, did, "duplicate field");
}

TEST_CASE("TestSubjectExactMatchRequired")
{
  // The subject policy must match attribute values exactly (the spec defines
  // matching via object.subset, i.e. equality), never as a substring. The
  // leaf certificate's CN and O are both "Microsoft Corporation"; no proper
  // substring, prefix or suffix of those values may satisfy the policy.
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const std::string base =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE";

  // Prefix substring of CN.
  test_resolve_error(
    chain, base + "::subject:CN:Microsoft", "invalid subject key/value");
  // Single-character substring of CN.
  test_resolve_error(
    chain, base + "::subject:CN:M", "invalid subject key/value"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
  // Suffix substring of CN.
  test_resolve_error(
    chain, base + "::subject:CN:Corporation", "invalid subject key/value"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
  // Interior substring of CN (with the space percent-encoded).
  test_resolve_error(
    chain, base + "::subject:CN:soft%20Corp", "invalid subject key/value"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
  // Substring of the O attribute.
  test_resolve_error(
    chain, base + "::subject:O:Micro", "invalid subject key/value"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

  // The exact, complete value still resolves.
  test_resolve_success(
    chain, base + "::subject:CN:Microsoft%20Corporation"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
}

TEST_CASE("TestSubjectUtf8Value")
{
  // The leaf certificate in this chain has a non-ASCII subject value,
  // O="café Ltd", encoded as a UTF8String. The value must be decoded as
  // UTF-8 and compared exactly. Before the UTF-8 fix the value was rendered
  // lossily (the multi-byte "é" became "..") so the exact match below would
  // have been (incorrectly) rejected.
  auto chain = load_certificate_chain("utf8-subject.pem");
  const std::string base =
    "did:x509:0:sha256:gq-05smrC6JilYZzYHrr7SOs3V_y_I4K6JMW3arCL2I";

  // Exact UTF-8 value (percent-encoded "café Ltd") resolves.
  test_resolve_success(chain, base + "::subject:O:caf%C3%A9%20Ltd");

  // A multi-byte-aware prefix substring of the value must be rejected, which
  // also confirms exact matching works correctly for non-ASCII values.
  test_resolve_error(
    chain, base + "::subject:O:caf%C3%A9", "invalid subject key/value");

  // The ASCII CN matches exactly.
  test_resolve_success(
    chain, base + "::subject:CN:didx509cpp%20UTF8%20Test%20Leaf"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
}

TEST_CASE("TestSubjectCustomOid")
{
  // The leaf certificate in this chain has a subject attribute whose OID
  // (emailAddress, 1.2.840.113549.1.9.1) is not in the short-name map used
  // by UqX509::subject(). For such OIDs the map key is the dotted-decimal
  // string produced by OBJ_obj2txt. Before the fix, OBJ_obj2txt also wrote a
  // trailing NUL into the std::string key, so subject.find() never matched a
  // user-supplied key without the NUL and the policy always failed.
  auto chain = load_certificate_chain("custom-oid-subject.pem");
  const std::string base =
    "did:x509:0:sha256:GFJJwNzxxVLDaUU8ajRT8r0oMVmt87HaeiXyk-zXqws";

  // Dotted-decimal OID key with the correct value resolves.
  test_resolve_success(
    chain,
    base + "::subject:1.2.840.113549.1.9.1:test%40example.com");

  // Dotted-decimal OID key with a wrong value is rejected.
  test_resolve_error(
    chain,
    base + "::subject:1.2.840.113549.1.9.1:wrong%40example.com",
    "invalid subject key/value");

  // Standard CN attribute still resolves (positive control).
  test_resolve_success(
    chain,
    base + "::subject:CN:didx509cpp%20Custom%20OID%20Test%20Leaf"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
}

TEST_CASE("TestDIDParserErrors")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE";
  test_resolve_error(chain, did, "invalid DID string");

  did =
    "did:x509:1:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  test_resolve_error(chain, did, "unsupported did:x509 version");

  did = // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject";
  test_resolve_error(chain, did, "invalid policy");

  did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN";
  test_resolve_error(chain, did, "key-value pairs required");

  did = // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:DC:example";
  test_resolve_error(chain, did, "unsupported subject key");

  did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::san:email";
  test_resolve_error(chain, did, "exactly one SAN type and value required");

  did = // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::eku:1.2.3:1.2.4";
  test_resolve_error(chain, did, "exactly one EKU required");

  did = // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::fulcio-issuer:issuer:extra";
  test_resolve_error(chain, did, "excessive arguments to fulcio-issuer");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestSAN")
{
  auto chain = load_certificate_chain("fulcio-email.pem");
  const auto* did =
    "did:x509:0:sha256:O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
    "::san:email:igarcia%40suse.com";
  test_resolve_success(chain, did);
}

TEST_CASE("TestSANInvalidType")
{
  auto chain = load_certificate_chain("fulcio-email.pem");
  const auto* did =
    "did:x509:0:sha256:O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
    "::san:uri:igarcia%40suse.com";
  test_resolve_error(chain, did, "SAN not found");
}

TEST_CASE("TestSANInvalidValue")
{
  auto chain = load_certificate_chain("fulcio-email.pem");
  const auto* did =
    "did:x509:0:sha256:O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
    "::email:bob%40example.com";
  test_resolve_error(chain, did, "unsupported did:x509 scheme");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestSANWithDns")
{
  auto chain = load_certificate_chain("dns-san.pem");
  const auto* did =
    "did:x509:0:sha256:T1HzOxsDN5SKU6VYKcUFzNVlWiLdxbJ4H7w5WuYcUkM"
    "::san:dns:san-test.example.com";
  test_resolve_success(chain, did);
}

TEST_CASE("TestSANWithIpAddressRejected")
{
  auto chain = load_certificate_chain("dns-san.pem");
  const auto* did =
    "did:x509:0:sha256:T1HzOxsDN5SKU6VYKcUFzNVlWiLdxbJ4H7w5WuYcUkM"
    "::san:ipaddress:127.0.0.1";
  test_resolve_error(chain, did, "unknown SAN type: ipaddress");
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestSANUnknownType")
{
  auto chain = load_certificate_chain("dns-san.pem");
  const auto* did =
    "did:x509:0:sha256:T1HzOxsDN5SKU6VYKcUFzNVlWiLdxbJ4H7w5WuYcUkM"
    "::san:other:value";
  test_resolve_error(chain, did, "unknown SAN type");
}

TEST_CASE("TestSANDnsWildcardNotExpanded")
{
  // The san policy must match SAN entries literally. A wildcard dNSName in the
  // certificate must not be expanded to match a specific host (X509_check_host
  // would otherwise match "evil.example.com" against a "*.example.com" SAN).
  auto chain = load_certificate_chain("wildcard-dns-san.pem");
  const std::string base =
    "did:x509:0:sha256:oytZAcT4RmC4rlV3x0AUg--_inU_2btxHHVxVbDDcG8";

  // A specific host must not match the wildcard SAN.
  test_resolve_error(
    chain, base + "::san:dns:evil.example.com", "SAN not found");

  // The literal wildcard value (percent-encoded '*') matches exactly.
  test_resolve_success(chain, base + "::san:dns:%2A.example.com");
}

TEST_CASE("TestSANUriEmbeddedNulNotTruncated")
{
  // The leaf has a uniformResourceIdentifier SAN whose value contains an
  // embedded NUL byte: "https://trusted.example\0.attacker.test". The value
  // must be compared using its explicit length so that the NUL cannot be used
  // to spoof a prefix of a pinned value.
  auto chain = load_certificate_chain("uri-san-embedded-nul.pem");
  const std::string base =
    "did:x509:0:sha256:oytZAcT4RmC4rlV3x0AUg--_inU_2btxHHVxVbDDcG8";

  // The prefix before the NUL must not match (no truncation at the NUL).
  test_resolve_error(
    chain,
    base + "::san:uri:https%3A%2F%2Ftrusted.example",
    "SAN not found");

  // The full value, including the percent-encoded NUL, matches exactly.
  test_resolve_success(
    chain,
    base +
      "::san:uri:https%3A%2F%2Ftrusted.example%00.attacker.test");
}

TEST_CASE("TestCNEmbeddedNulNotTruncated")
{
  // The certificate has CN = "trusted\x00evil" (embedded NUL).
  // has_common_name() must compare using the explicit ASN.1 length, not as a
  // NUL-terminated C string.  A certificate whose CN is "trusted\0evil" must
  // NOT compare equal to "trusted" (no truncation at the NUL), and MUST
  // compare equal to the full value including the NUL.
  UqX509 const cert(load_certificate_chain("cn-embedded-nul.pem"));

  // The prefix before the NUL must not match (no truncation at the NUL).
  CHECK_FALSE(cert.has_common_name("trusted"));

  // The full value, including the embedded NUL, must match exactly.
  CHECK(cert.has_common_name(std::string("trusted\0evil", 12)));

  // An unrelated value must not match.
  CHECK_FALSE(cert.has_common_name("evil"));
}

TEST_CASE("TestCNUtf8Value")
{
  // The certificate has CN = "café Test", a non-ASCII UTF-8 value stored as
  // a UTF8String.  has_common_name() must decode it correctly via
  // ASN1_STRING_to_UTF8 rather than treating it as raw bytes.
  UqX509 const cert(load_certificate_chain("cn-utf8.pem"));

  // Exact UTF-8 value must match.
  CHECK(cert.has_common_name("caf\xc3\xa9 Test"));

  // A lossy or partial representation must not match.
  CHECK_FALSE(cert.has_common_name("caf Test"));
  CHECK_FALSE(cert.has_common_name("cafe Test"));
}

TEST_CASE("TestSANNoSubjectFallback")
{
  // The leaf has only a URI SAN, but its subject CN is a hostname and its
  // subject contains an emailAddress attribute. X509_check_host /
  // X509_check_email would fall back to those subject fields when no SAN of
  // the matching type exists; the san policy must only consider SAN entries.
  auto chain = load_certificate_chain("san-subject-fallback.pem");
  const std::string base =
    "did:x509:0:sha256:oytZAcT4RmC4rlV3x0AUg--_inU_2btxHHVxVbDDcG8";

  // CN is "fallback.example.com" but there is no dNSName SAN.
  test_resolve_error(
    chain, base + "::san:dns:fallback.example.com", "SAN not found");

  // The subject has emailAddress="fallback@example.com" but no rfc822Name SAN.
  test_resolve_error(
    chain, base + "::san:email:fallback%40example.com", "SAN not found");

  // The actual URI SAN still matches (positive control).
  test_resolve_success(
    chain, base + "::san:uri:https%3A%2F%2Fexample.com%2Fanchor");
}

TEST_CASE("TestBadEKU")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::eku:1.3.6.1.5.5.7.3.12";
  test_resolve_error(chain, did, "EKU not found");
}

TEST_CASE("TestGoodEKU")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::eku:1.3.6.1.4.1.311.10.3.21";
  test_resolve_success(chain, did);
}

TEST_CASE("TestEKUInvalidValue")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::eku:1.2.3";
  test_resolve_error(chain, did, "EKU not found");
}

TEST_CASE("TestEKUNonCanonicalValue")
{
  // The did:x509 ABNF restricts eku to a dotted-decimal OID and compares it
  // as a string, so every spelling other than the canonical one must be
  // rejected rather than parsed leniently by OBJ_txt2obj. Previously, these
  // all resolved against the 1.3.6.1.4.1.311.10.3.21 EKU and the raw DID
  // string, NUL byte included, was copied into the DID document.
  auto chain = load_certificate_chain("ms-code-signing.pem");
  const std::string base =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE::eku:";
  for (const auto& value : std::vector<std::string>{
         "1.3.6.1.4.1.311.10.3.021",
         "1.3.6.1.4.1.311.10.3.21.",
         ".1.3.6.1.4.1.311.10.3.21",
         "1.3.6.1.4.1.311.10.3..21",
         "1 3 6 1 4 1 311 10 3 21",
         "1.3.6.1.4.1.311.10.3.21%00",
         std::string("1.3.6.1.4.1.311.10.3.21\0garbage", 31),
         "1.3.6.1.4.1.311.10.3.2a",
         ""})
  {
    CAPTURE(value);
    test_resolve_error(chain, base + value, "invalid EKU");
  }
}

TEST_CASE("TestFulcioIssuerWithEmailSAN")
{
  auto chain = load_certificate_chain("fulcio-email.pem");
  const auto* did =
    "did:x509:0:sha256:O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
    "::fulcio-issuer:github.com%2Flogin%2Foauth"
    "::san:email:igarcia%40suse.com";
  test_resolve_success(chain, did);
}

TEST_CASE("TestFulcioIssuerWithURISAN")
{
  auto chain = load_certificate_chain("fulcio-github-actions.pem");
  const auto* did =
    "did:x509:0:sha256:O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
    "::fulcio-issuer:token.actions.githubusercontent.com"
    "::san:uri:https%3A%2F%2Fgithub.com%2Fbrendancassells%2Fmcw-continuous-"
    "delivery-lab-files%2F.github%2Fworkflows%2Ffabrikam-web.yml%40refs%"
    "2Fheads%2Fmain";
  test_resolve_success(chain, did);
}

TEST_CASE("TestInvalidFulcioIssuer")
{
  auto chain = load_certificate_chain("fulcio-email.pem");
  const auto* did =
    "did:x509:0:sha256:O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
    "::fulcio-issuer:example.com"
    "::san:email:igarcia%40suse.com";
  test_resolve_error(chain, did, "invalid fulcio-issuer");
}

TEST_CASE("TestDIDDocumentKeyUsageSections")
{
  auto chain = load_certificate_chain("ms-code-signing.pem");
  std::string did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  auto doc = nlohmann::json::parse(resolve(chain, did, true));
  CHECK(doc["authentication"] == nlohmann::json::array({did + "#0"}));
  CHECK(doc["assertionMethod"] == nlohmann::json::array({did + "#0"}));
  CHECK(doc["keyAgreement"] == nlohmann::json::array({did + "#0"}));

  chain = load_certificate_chain("dns-san.pem");
  did =
    "did:x509:0:sha256:T1HzOxsDN5SKU6VYKcUFzNVlWiLdxbJ4H7w5WuYcUkM"
    "::san:dns:san-test.example.com";
  doc = nlohmann::json::parse(resolve(chain, did, true));
  CHECK(doc["authentication"] == nlohmann::json::array({did + "#0"}));
  CHECK(doc["assertionMethod"] == nlohmann::json::array({did + "#0"}));
  CHECK_FALSE(doc.contains("keyAgreement"));
}

TEST_CASE("TestResolveChainDirectly")
{
  auto chain_pem = load_certificate_chain("ms-code-signing.pem");
  UqSTACK_OF_X509 const chain(chain_pem);
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  auto valid_chain = resolve_chain(chain, did, true);
  CHECK(valid_chain.size() == 3);
  CHECK(nlohmann::json::parse(valid_chain.front().public_jwk()).contains("kty"));
}

TEST_CASE("TestVerifyHonorsProvidedRoots")
{
  // verify() must anchor trust on the roots it is given, not on the chain's
  // own last certificate. The loop previously added back() (the chain's last
  // certificate) for every entry in `roots`, ignoring the provided roots.
  UqSTACK_OF_X509 const chain(load_certificate_chain("ms-code-signing.pem"));

  // A certificate from an unrelated chain that signed nothing in `chain`.
  UqSTACK_OF_X509 const unrelated(load_certificate_chain("fulcio-email.pem"));
  std::vector<UqX509> roots;
  roots.emplace_back(unrelated.back());

  // With trust anchored only on the unrelated root, there is no valid path, so
  // verification must fail. The previous code ignored `roots` and trusted
  // chain.back(), which made this wrongly succeed.
  REQUIRE_THROWS_WITH(
    (void)chain.verify(roots, true),
    doctest::Contains("certificate chain verification failed"));
}

TEST_CASE("TestInvalidLeafOnly")
{
  auto chain = load_certificate_chain("containerplat-leaf.pem");
  REQUIRE_THROWS_WITH(
    resolve(
      chain,
      "did:x509:0:sha256:pDI-AL3g4rw3cHMC_dmMKpdzFF8JMFzWvfIzbK9_DbQ"
      "::eku:1.3.6.1.4.1.311.76.59.1.2",
      true),
    doctest::Contains("certificate chain too short"));
}

std::vector<uint8_t> base64url_decode(const std::string& in)
{
  std::string b64 = in;
  std::replace(b64.begin(), b64.end(), '-', '+');
  std::replace(b64.begin(), b64.end(), '_', '/');
  const size_t pad = (4 - (b64.size() % 4)) % 4;
  b64.append(pad, '=');

  std::vector<uint8_t> out((b64.size() / 4) * 3);
  const int decoded_len = EVP_DecodeBlock(out.data(),
    std::bit_cast<const unsigned char*>(b64.data()),
    static_cast<int>(b64.size()));
  if (decoded_len < 0)
  {
    return {};
  }

  auto out_len = static_cast<size_t>(decoded_len);
  if (pad <= out_len)
  {
    out_len -= pad;
  }
  out.resize(out_len);
  return out;
}

const nlohmann::json& specification_test_vectors()
{
  static const auto vectors =
    nlohmann::json::parse(load_test_data("test-vectors.json"));
  return vectors;
}

const nlohmann::json& specification_test_vector(const std::string& id)
{
  for (const auto& vector : specification_test_vectors())
  {
    if (vector.at("id") == id)
    {
      return vector;
    }
  }
  throw std::runtime_error("unknown test vector: " + id);
}

std::vector<std::string> vector_certificate_chain(const nlohmann::json& vector)
{
  std::vector<std::string> chain;
  for (const auto& encoded : vector.at("input").at("chain"))
  {
    const auto bytes = base64url_decode(encoded.get<std::string>());
    const UqBIO der(bytes);
    const std::unique_ptr<X509, decltype(&X509_free)> cert(
      d2i_X509_bio(der, nullptr), X509_free);
    CHECKNULL(cert.get());
    UqBIO pem;
    CHECK1(PEM_write_bio_X509(pem, cert.get()));
    chain.push_back(pem.to_string());
  }
  return chain;
}

std::string vector_pem_chain(const nlohmann::json& vector)
{
  std::string pem_chain;
  for (const auto& pem : vector_certificate_chain(vector))
  {
    pem_chain += pem;
  }
  return pem_chain;
}

// test-vectors.json is the upstream did:x509 specification test suite,
// https://github.com/microsoft/did-x509/blob/main/test-vectors.json
TEST_CASE("did:x509 specification vectors")
{
  const auto& vectors = specification_test_vectors();
  REQUIRE(vectors.is_array());
  REQUIRE(vectors.size() == 227);
  for (const auto& vector : vectors)
  {
    SUBCASE(vector.at("id").get_ref<const std::string&>().c_str())
    {
      const auto pems = vector_certificate_chain(vector);
      const auto pem_chain = vector_pem_chain(vector);
      const UqSTACK_OF_X509 chain(pems);
      const auto did = vector.at("input").at("did").get<std::string>();
      const auto& output = vector.at("output");
      // The vectors do not check certificate validity periods.
      if (output.contains("error"))
      {
        REQUIRE_THROWS_AS(resolve_chain(chain, did, true), std::runtime_error);
        REQUIRE_THROWS_AS(resolve(pem_chain, did, true), std::runtime_error);
        REQUIRE_THROWS_AS(resolve_jwk(pems, did, true), std::runtime_error);
      }
      else
      {
        UqSTACK_OF_X509 verified;
        REQUIRE_NOTHROW(verified = resolve_chain(chain, did, true));
        CHECK(verified.size() == chain.size());
        CHECK(verified.front().der() == chain.front().der());
        const auto& expected_document = output.at("document");
        test_resolve_success(pem_chain, did);
        CHECK(
          nlohmann::json::parse(resolve(pem_chain, did, true)) ==
          expected_document);
        CHECK(
          nlohmann::json::parse(resolve_jwk(pems, did, true)) ==
          expected_document.at("verificationMethod").at(0).at("publicKeyJwk"));
      }
    }
  }
}

TEST_CASE("TestSubjectDuplicateAttributeRejected")
{
  // The leaf subject is "CN=Other, CN=Leaf". The did:x509 JSON model does not
  // support repeated attributes, so the chain must be rejected instead of
  // matching ::subject:CN:Leaf against either value.
  const auto& vector =
    specification_test_vector("duplicate-certificate-subject-attribute");
  const auto did = vector.at("input").at("did").get<std::string>();
  REQUIRE(did.ends_with("::subject:CN:Leaf"));
  const auto pem_chain = vector_pem_chain(vector);
  const auto other_did =
    did.substr(0, did.rfind("::")) + "::subject:CN:Other";
  for (const auto& candidate : {did, other_did})
  {
    CAPTURE(candidate);
    REQUIRE_THROWS_WITH( // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
      resolve(pem_chain, candidate, true),
      doctest::Contains("duplicate attribute: CN"));
  }
}

TEST_CASE("TestValidityPeriodEnforcedUnlessIgnored")
{
  // The whole chain expired on 2021-01-01, so it only resolves when the
  // caller explicitly asks to ignore validity periods.
  const auto& vector =
    specification_test_vector("certificate-validity-periods-are-not-checked");
  const auto did = vector.at("input").at("did").get<std::string>();
  const auto pem_chain = vector_pem_chain(vector);
  const auto pems = vector_certificate_chain(vector);
  REQUIRE_NOTHROW((void)resolve(pem_chain, did, true));
  REQUIRE_THROWS_WITH(
    (void)resolve(pem_chain, did, false),
    doctest::Contains("certificate chain verification failed"));
  REQUIRE_THROWS_WITH(
    (void)resolve(pem_chain, did),
    doctest::Contains("certificate chain verification failed"));
  REQUIRE_THROWS_WITH(
    (void)resolve_jwk(pems, did, false),
    doctest::Contains("certificate chain verification failed"));
  REQUIRE_THROWS_WITH(
    (void)resolve_chain(UqSTACK_OF_X509(pems), did, false),
    doctest::Contains("certificate chain verification failed"));
}

std::string der_octets(std::initializer_list<uint8_t> bytes)
{
  return {bytes.begin(), bytes.end()};
}

std::string der_tlv(uint8_t tag, const std::string& content)
{
  std::string encoded(1, static_cast<char>(tag));
  if (content.size() < 128)
  {
    encoded.push_back(static_cast<char>(content.size()));
  }
  else
  {
    std::string octets;
    for (size_t length = content.size(); length != 0; length >>= 8)
    {
      octets.push_back(static_cast<char>(length & 0xff));
    }
    encoded.push_back(static_cast<char>(0x80 | octets.size()));
    encoded.append(octets.rbegin(), octets.rend());
  }
  return encoded + content;
}

UqX509_EXTENSION raw_extension(
  const std::string& oid, const std::string& encoded, bool critical = false)
{
  const std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)>
    data(ASN1_OCTET_STRING_new(), ASN1_OCTET_STRING_free);
  CHECKNULL(data.get());
  CHECK1(ASN1_OCTET_STRING_set(
    data.get(),
    std::bit_cast<const unsigned char*>(encoded.data()),
    static_cast<int>(encoded.size())));
  const std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
    X509_EXTENSION_create_by_OBJ(
      nullptr, UqASN1_OBJECT(oid), static_cast<int>(critical), data.get()),
    X509_EXTENSION_free);
  CHECKNULL(ext.get());
  return {ext.get()};
}

std::string othername_der(const std::string& inner)
{
  const std::string oid = "\x06\x0a\x2b\x06\x01\x04\x01\x83\xbf\x30\x01\x07";
  return der_tlv(0xa0, oid + der_tlv(0xa0, inner));
}

TEST_CASE("Strict DER UTF8String and OtherName decoding")
{
  const std::vector<std::string> valid = {
    "",
    "alice!example.com",
    "\xef\xbf\xbd",
    "caf\xc3\xa9",
    "\xf4\x8f\xbf\xbf",
    std::string(1, '\0'),
    std::string(127, 'a'),
    std::string(128, 'a'),
    std::string(255, 'a'),
    std::string(256, 'a'),
    std::string(65536, 'a'),
    std::string(126, 'a') + "\xc3\xa9"};
  for (const auto& value : valid)
  {
    const auto encoded = der_tlv(0x0c, value);
    CHECK(decode_der_utf8_string(encoded) == value);
    const auto ext =
      raw_extension("2.5.29.17", der_tlv(0x30, othername_der(encoded)));
    const UqSUBJECT_ALT_NAME san(ext);
    REQUIRE(san.size() == 1);
    CHECK(san.at(0).othername_value() == value);
  }

  const std::vector<std::string> invalid = {
    "",
    "alice!example.com",
    der_octets({0x16, 0x01, 'a'}),
    der_octets({0x13, 0x01, 'a'}),
    der_octets({0x1e, 0x02, 0x00, 'a'}),
    der_octets({0x04, 0x01, 'a'}),
    der_octets({0x02, 0x01, 0x01}),
    der_octets({0x4c, 0x01, 'a'}),
    der_octets({0x8c, 0x01, 'a'}),
    der_octets({0xcc, 0x01, 'a'}),
    der_octets({0x2c, 0x03, 0x0c, 0x01, 'a'}),
    der_octets({0x1f, 0x0c, 0x01, 'a'}),
    der_octets({0x0c}),
    der_octets({0x0c, 0x80}),
    der_octets({0x0c, 0xff}),
    der_octets({0x0c, 0x82, 0x01}),
    der_octets({0x0c, 0x81, 0x01, 'a'}),
    der_octets({0x0c, 0x82, 0x00, 0x80}) + std::string(128, 'a'),
    der_octets({0x0c, 0x02, 'a'}),
    der_octets({0x0c, 0x01, 'a', 'b'}),
    der_octets({0x0c, 0x01, 'a', 0x0c, 0x01, 'b'}),
    der_octets({0x0c, 0x01, 0xff}),
    der_octets({0x0c, 0x02, 0xc0, 0xaf}),
    der_octets({0x0c, 0x03, 0xed, 0xa0, 0x80}),
    der_octets({0x0c, 0x04, 0xf4, 0x90, 0x80, 0x80}),
    der_octets({0x0c, 0x01, 0xc3}),
    der_octets(
      {0x0c, 0x89, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})};
  const auto good = othername_der(der_tlv(0x0c, "alice!example.com"));
  for (const auto& encoded : invalid)
  {
    INFO(to_base64(std::vector<uint8_t>(encoded.begin(), encoded.end())));
    CHECK_THROWS_AS(decode_der_utf8_string(encoded), std::runtime_error);
    const auto bad = othername_der(encoded);
    for (const auto& names : {good + bad, bad + good})
    {
      const auto ext = raw_extension("2.5.29.17", der_tlv(0x30, names));
      CHECK_THROWS_AS((void)UqSUBJECT_ALT_NAME{ext}, std::runtime_error);
    }
  }
}

TEST_CASE("OtherName explicit wrappers must be well formed")
{
  const std::string oid = "\x06\x0a\x2b\x06\x01\x04\x01\x83\xbf\x30\x01\x07";
  const auto value = der_tlv(0x0c, "alice!example.com");
  const std::vector<std::string> wrappers = {
    value,
    der_tlv(0x80, value),
    der_tlv(0xa1, value),
    der_tlv(0xa0, value + value)};
  for (const auto& wrapper : wrappers)
  {
    const auto ext =
      raw_extension("2.5.29.17", der_tlv(0x30, der_tlv(0xa0, oid + wrapper)));
    CHECK_THROWS_AS((void)UqSUBJECT_ALT_NAME{ext}, std::runtime_error);
  }
}

TEST_CASE("Duplicate SAN extensions fail without breaking move ownership")
{
  const auto pem =
    split_x509_cert_bundle(load_certificate_chain("ms-code-signing.pem"))
      .front();
  const UqX509 cert(pem);
  const auto ext = raw_extension(
    "2.5.29.17",
    der_tlv(0x30, othername_der(der_tlv(0x0c, "alice!example.com"))));
  CHECK1(X509_add_ext(cert, ext, -1));
  CHECK1(X509_add_ext(cert, ext, -1));
  REQUIRE_THROWS_WITH(
    (void)cert.subject_alternative_name(), "duplicate SAN extension");
}

TEST_CASE("Every registered Fulcio field is decoded strictly")
{
  REQUIRE(fulcio_extension_oids().size() == 17);
  const auto pem =
    split_x509_cert_bundle(load_certificate_chain("ms-code-signing.pem"))
      .front();
  for (const auto& entry : fulcio_extension_oids())
  {
    const auto& field = entry.first;
    const auto& oid = entry.second;
    INFO(field);
    CHECK_FALSE(UqX509(pem).fulcio_extension(field).has_value());
    for (const auto& value :
         {std::string{}, std::string("opaque:%/caf\xc3\xa9")})
    {
      const UqX509 cert(pem);
      const auto ext = raw_extension(oid, der_tlv(0x0c, value));
      CHECK1(X509_add_ext(cert, ext, -1));
      CHECK(cert.fulcio_extension(field) == value);
    }
    {
      const UqX509 cert(pem);
      const auto ext = raw_extension(oid, der_tlv(0x16, "opaque"));
      CHECK1(X509_add_ext(cert, ext, -1));
      CHECK_THROWS_WITH(
        (void)cert.fulcio_extension(field),
        doctest::Contains("primitive DER UTF8String"));
    }
    {
      const UqX509 cert(pem);
      const auto ext = raw_extension(oid, der_tlv(0x0c, "opaque"), true);
      CHECK1(X509_add_ext(cert, ext, -1));
      CHECK_THROWS_WITH(
        (void)cert.fulcio_extension(field), doctest::Contains("critical"));
    }
    {
      const UqX509 cert(pem);
      const auto ext = raw_extension(oid, der_tlv(0x0c, "opaque"));
      CHECK1(X509_add_ext(cert, ext, -1));
      CHECK1(X509_add_ext(cert, ext, -1));
      CHECK_THROWS_WITH(
        (void)cert.fulcio_extension(field), doctest::Contains("duplicate"));
    }
  }
}

TEST_CASE("Repeated Fulcio extensions only fail when selected on the leaf")
{
  // A certificate that repeats an extension is not valid X.509, but OpenSSL
  // parses it. The specification requires rejecting it only when a policy
  // selects the repeated extension; the upstream vectors cover that through
  // resolution, and the other malformed cases.
  const auto pems =
    split_x509_cert_bundle(load_certificate_chain("fulcio-othername.pem"));
  const auto ext = raw_extension(
    fulcio_extension_oids().at("source-repository-uri"),
    der_tlv(0x0c, "opaque"));
  for (const size_t index : {size_t{0}, size_t{1}})
  {
    CAPTURE(index);
    // The certificates are modified after parsing, so their signatures no
    // longer hold: only the policy checks are exercised.
    const UqSTACK_OF_X509 chain(pems);
    const auto cert = chain.at(index);
    CHECK1(X509_add_ext(cert, ext, -1));
    CHECK1(X509_add_ext(cert, ext, -1));
    const auto did =
      "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der()));
    for (const auto* policy :
         {"::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com",
          "::fulcio-issuer:legacy.example.com",
          "::fulcio:token-subject:alice"})
    {
      CHECK_NOTHROW(verify(chain, did + policy));
    }
    CHECK_THROWS_WITH(
      verify(chain, did + "::fulcio:source-repository-uri:opaque"),
      doctest::Contains(
        index == 0 ? "duplicate Fulcio extension" :
                     "Fulcio extension not found"));
  }
}

TEST_CASE("Fulcio and OtherName predicates through document and JWK resolution")
{
  const auto pem = load_certificate_chain("fulcio-othername.pem");
  const UqSTACK_OF_X509 chain(pem);
  const auto base =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der()));
  const std::string alice =
    "::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com";
  const std::string bob =
    "::san:othername:1.3.6.1.4.1.57264.1.7:bob%21example.com";
  const std::string v2 = "::fulcio:issuer:https%3A%2F%2Fv2.example.com";
  const std::string legacy = "::fulcio-issuer:legacy.example.com";

  test_resolve_success(pem, base + alice);
  test_resolve_success(pem, base + v2 + v2);
  test_resolve_success(pem, base + alice + "#requested");
  test_resolve_success(
    pem, base + "::fulcio:issuer:https%3a%2f%2fv2.example.com#requested");
  test_resolve_success(pem, base + bob + alice + bob);
  test_resolve_success(
    pem,
    base + alice + "::san:dns:othername.example.com" + v2 + legacy +
      "::fulcio:token-subject:alice");
  test_resolve_error(
    pem, base + "::san:othername:1.3.6.1.4.1.57264.1.7:alice", "SAN not found");
  test_resolve_error(
    pem,
    base + alice + "::san:othername:1.3.6.1.4.1.57264.1.7:carol%21example.com",
    "SAN not found");
  test_resolve_error(
    pem, base + "::fulcio-issuer:v2.example.com", "invalid fulcio-issuer");
  test_resolve_error(
    pem,
    base + "::fulcio:issuer:https%3A%2F%2Flegacy.example.com",
    "invalid Fulcio field/value");
  test_resolve_error(
    pem,
    base + "::fulcio:deployment-environment:root-only", // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
    "Fulcio extension not found"); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("Malformed percent escapes cannot match literal Fulcio values")
{
  const auto pem = load_certificate_chain("fulcio-othername.pem");
  const UqSTACK_OF_X509 chain(pem);
  const auto base =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der()));
  test_resolve_success(pem, base + "::fulcio:runner-environment:opaque%25GG");
  const auto did = base + "::fulcio:runner-environment:opaque%GG";
  test_resolve_error(pem, did, "invalid percent-encoded");
  test_resolve_jwk_error(
    split_x509_cert_bundle(pem), did, "invalid percent-encoded");
  REQUIRE_THROWS_WITH(
    (void)resolve_chain(chain, did, true),
    doctest::Contains("invalid percent-encoded"));
}

TEST_CASE("Registered OtherName SANs on CAs are decoded eagerly")
{
  const auto pem = load_certificate_chain("fulcio-ca-othername-invalid.pem");
  const UqSTACK_OF_X509 chain(pem);
  std::vector<UqX509> roots;
  roots.emplace_back(chain.back());
  REQUIRE_NOTHROW((void)chain.verify(roots, true));
  const auto did =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der())) +
    "::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com";
  test_resolve_error(pem, did, "primitive DER");
  test_resolve_jwk_error(split_x509_cert_bundle(pem), did, "primitive DER");
  REQUIRE_THROWS_WITH(
    (void)resolve_chain(chain, did, true), doctest::Contains("primitive DER"));
}

TEST_CASE("Existing SAN types require strict nonempty UTF8 scalars")
{
  const auto pem = load_certificate_chain("san-scalar-syntax.pem");
  const auto pems = split_x509_cert_bundle(pem);
  const UqSTACK_OF_X509 chain(pems);
  const auto base =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der()));
  const std::vector<std::pair<std::string, std::string>> cases = {
    {"dns", "literal%25GG.example.com"},
    {"email", "literal%25GG%40example.com"},
    {"uri", "urn%3Aliteral%25GG"}};
  for (const auto& entry : cases)
  {
    SUBCASE(entry.first.c_str())
    {
      const auto prefix = base + "::san:" + entry.first + ":";
      test_resolve_success(pem, prefix + entry.second);
      auto malformed = entry.second;
      const auto percent = malformed.find("%25");
      REQUIRE(percent != std::string::npos);
      malformed.replace(percent, 3, "%");
      for (const auto& encoded : {malformed, std::string{}})
      {
        const auto did = prefix + encoded;
        test_resolve_error(pem, did, "percent-encoded");
        test_resolve_jwk_error(pems, did, "percent-encoded");
        REQUIRE_THROWS_WITH(
          (void)resolve_chain(chain, did, true),
          doctest::Contains("percent-encoded"));
      }
      const auto did = prefix + "%FF";
      test_resolve_error(pem, did, "not valid UTF-8");
      test_resolve_jwk_error(pems, did, "not valid UTF-8");
      REQUIRE_THROWS_WITH(
        (void)resolve_chain(chain, did, true),
        doctest::Contains("not valid UTF-8"));
    }
  }
}

TEST_CASE("Subject and legacy issuer scalars use the same strict decoding")
{
  const auto pem = load_certificate_chain("san-scalar-syntax.pem");
  const auto pems = split_x509_cert_bundle(pem);
  const UqSTACK_OF_X509 chain(pems);
  const auto base =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der()));
  const std::vector<std::pair<std::string, std::string>> cases = {
    {"subject:CN:", "literal%25GG"},
    {"fulcio-issuer:", "literal%25GG.example.com"}};
  for (const auto& entry : cases)
  {
    SUBCASE(entry.first.c_str())
    {
      const auto prefix = base + "::" + entry.first;
      test_resolve_success(pem, prefix + entry.second);
      auto malformed = entry.second;
      malformed.replace(malformed.find("%25"), 3, "%");
      const auto did = prefix + malformed;
      test_resolve_error(pem, did, "percent-encoded");
      test_resolve_jwk_error(pems, did, "percent-encoded");
      REQUIRE_THROWS_WITH(
        (void)resolve_chain(chain, did, true),
        doctest::Contains("percent-encoded"));
    }
  }
}

TEST_CASE(
  "DID URL paths and queries fail while encoded values and fragments work")
{
  const auto pem = load_certificate_chain("san-scalar-syntax.pem");
  const auto pems = split_x509_cert_bundle(pem);
  const UqSTACK_OF_X509 chain(pems);
  const auto base =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der()));
  const std::string uri =
    "::san:uri:https%3A%2F%2Fexample.com%2Fuser%3Fkey%3Dvalue";
  test_resolve_success(pem, base + uri);
  test_resolve_success(pem, base + uri + "#requested/path?query");
  const std::vector<std::pair<std::string, std::string>> cases = {
    {"::san:uri:https%3A%2F%2Fexample.com/user%3Fkey%3Dvalue", "DID URL paths"},
    {"::san:uri:https%3A%2F%2Fexample.com%2Fuser?key%3Dvalue",
     "DID URL queries"}};
  for (const auto& entry : cases)
  {
    SUBCASE(entry.second.c_str())
    {
      const auto did = base + entry.first + "#requested/path?query";
      const char* const error =
        entry.second == "DID URL paths" ? "DID URL paths" : "DID URL queries";
      test_resolve_error(pem, did, error);
      test_resolve_jwk_error(pems, did, error);
      REQUIRE_THROWS_WITH(
        (void)resolve_chain(chain, did, true), doctest::Contains(error));
    }
  }
}

TEST_CASE("DID prefix requires exactly the specified components")
{
  const auto pem = load_certificate_chain("fulcio-othername.pem");
  const auto pems = split_x509_cert_bundle(pem);
  const UqSTACK_OF_X509 chain(pems);
  const auto did =
    "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der())) +
    ":extra::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com";
  test_resolve_error(pem, did, "unsupported method");
  test_resolve_jwk_error(pems, did, "unsupported method");
  REQUIRE_THROWS_WITH(
    (void)resolve_chain(chain, did, true),
    doctest::Contains("unsupported method"));
}

TEST_CASE("Path building cannot discard malformed or duplicated chain evidence")
{
  const auto good =
    split_x509_cert_bundle(load_certificate_chain("fulcio-othername.pem"));
  const auto bad = split_x509_cert_bundle(
    load_certificate_chain("fulcio-ca-othername-invalid.pem"));
  const UqSTACK_OF_X509 good_chain(good);
  const auto did =
    "did:x509:0:sha256:" + to_base64url(sha256(good_chain.back().der())) +
    "::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com";
  const std::vector<std::vector<std::string>> cases = {
    {good[0], bad[1], good[1]}, {good[0], good[1], good[1]}};
  for (const auto& pems : cases)
  {
    const UqSTACK_OF_X509 chain(pems);
    std::vector<UqX509> roots;
    roots.emplace_back(chain.back());
    UqSTACK_OF_X509 verified;
    REQUIRE_NOTHROW(verified = chain.verify(roots, true));
    REQUIRE(verified.size() == 2);
    REQUIRE(chain.size() == 3);
    std::string pem;
    for (const auto& cert : pems)
    {
      pem += cert + "\n";
    }
    test_resolve_error(pem, did, "verified chain");
    test_resolve_jwk_error(pems, did, "verified chain");
    REQUIRE_THROWS_WITH(
      (void)resolve_chain(chain, did, true),
      doctest::Contains("verified chain"));
  }
}

TEST_CASE("Malformed IA5 SANs fail eagerly even beside a valid OtherName match")
{
  const std::vector<std::string> cases = {
    "san-nonascii-dns.pem", "san-nonascii-email.pem", "san-nonascii-uri.pem"};
  for (const auto& path : cases)
  {
    SUBCASE(path.c_str())
    {
      const auto pem = load_certificate_chain(path);
      const auto pems = split_x509_cert_bundle(pem);
      const UqSTACK_OF_X509 chain(pems);
      std::vector<UqX509> roots;
      roots.emplace_back(chain.back());
      REQUIRE_NOTHROW((void)chain.verify(roots, true));
      const auto did =
        "did:x509:0:sha256:" + to_base64url(sha256(chain.back().der())) +
        "::san:othername:1.3.6.1.4.1.57264.1.7:alice%21example.com";
      test_resolve_error(pem, did, "IA5String");
      test_resolve_jwk_error(pems, did, "IA5String");
      REQUIRE_THROWS_WITH(
        (void)resolve_chain(chain, did, true), doctest::Contains("IA5String"));
    }
  }
}

TEST_CASE("TestEcJwkCoordinatePadding")
{
  // ec-leading-zero.pem has an EC P-256 leaf whose x coordinate begins with a
  // zero byte. RFC 7518 requires both coordinates to be encoded as the full
  // 32-octet field element, so the JWK must left-pad them rather than emit the
  // minimal (31-octet) big-endian integer encoding.
  auto chain = load_certificate_chain("ec-leading-zero.pem");
  const auto* did =
    "did:x509:0:sha256:SGI1ucfnPQ6_Rx2YIurUyv75tHSapBv2_aiXaGtxP8w"
    "::subject:CN:didx509cpp%20EC%20Test%20Leaf";

  auto doc = nlohmann::json::parse(resolve(chain, did, true));
  auto jwk = doc["verificationMethod"][0]["publicKeyJwk"];
  CHECK(jwk["kty"] == "EC");
  CHECK(jwk["crv"] == "P-256");

  const auto x = base64url_decode(jwk["x"].get<std::string>());
  const auto y = base64url_decode(jwk["y"].get<std::string>());
  CHECK(x.size() == 32);
  CHECK(y.size() == 32);
  // The fixture's leading zero byte must be preserved by the padding.
  CHECK(x.front() == 0x00);
}

TEST_CASE("to_base64 and to_base64url empty input")
{
  CHECK(to_base64({}) == "");
  CHECK(to_base64url({}) == "");
}

TEST_CASE("TestEd25519Resolution")
{
  const std::string did =
    "did:x509:0:sha256:_hPkzgx8FRjMo-VtFRP8OGW-en90b7Z0tXnbCiR7sJE"
    "::subject:CN:didx509cpp%20Ed25519%20Test%20Leaf";
  const nlohmann::json expected_jwk = {
    {"kty", "OKP"},
    {"crv", "Ed25519"},
    {"x", "AEPfvONHCoKhZDH4l1mi4jOEQ0BQEDNtKgRe8WvO8VI"}};

  for (const auto* fixture : // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
       {"ed25519.pem", "ed25519-no-key-usage.pem", "ed25519-mixed-chain.pem"})
  {
    const std::string fixture_name = fixture;
    CAPTURE(fixture_name);
    const auto chain_pem = load_certificate_chain(fixture);
    const UqSTACK_OF_X509 chain(chain_pem);
    const auto valid_chain = resolve_chain(chain, did, true);
    const auto leaf = valid_chain.front();
    CHECK(EVP_PKEY_base_id(leaf.public_key()) == EVP_PKEY_ED25519);
    CHECK(
      leaf.has_key_usage() ==
      (std::string_view(fixture) != "ed25519-no-key-usage.pem"));
    CHECK(nlohmann::json::parse(leaf.public_jwk()) == expected_jwk);

    test_resolve_success(chain_pem, did);
    const auto doc = nlohmann::json::parse(resolve(chain_pem, did, true));
    CHECK(doc["verificationMethod"][0]["publicKeyJwk"] == expected_jwk);
    CHECK(doc["authentication"] == nlohmann::json::array({did + "#0"}));
    CHECK(doc["assertionMethod"] == nlohmann::json::array({did + "#0"}));
    CHECK_FALSE(doc.contains("keyAgreement"));

    const auto jwk = nlohmann::json::parse(
      resolve_jwk(split_x509_cert_bundle(chain_pem), did, true));
    CHECK(jwk == expected_jwk);
    const auto raw_key = base64url_decode(jwk["x"].get<std::string>());
    REQUIRE(raw_key.size() == 32);
    CHECK(raw_key.front() == 0x00);
  }
}

TEST_CASE("TestEd25519InvalidKeyUsage")
{
  const std::string did =
    "did:x509:0:sha256:_hPkzgx8FRjMo-VtFRP8OGW-en90b7Z0tXnbCiR7sJE"
    "::subject:CN:didx509cpp%20Ed25519%20Test%20Leaf";

  for (const auto* fixture : // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
       {"ed25519-key-agreement.pem", "ed25519-signature-and-key-agreement.pem"})
  {
    const std::string fixture_name = fixture;
    CAPTURE(fixture_name);
    const auto chain = load_certificate_chain(fixture);
    const auto* error =
      "Ed25519 certificate key usage must not include key agreement";
    test_resolve_error(chain, did, error);
    test_resolve_jwk_error(split_x509_cert_bundle(chain), did, error); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
  }

  // All of these also carry digitalSignature, so the encipherment bit alone
  // is what causes the rejection.
  for (const auto* fixture : // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
       {"ed25519-key-encipherment.pem",
        "ed25519-data-encipherment.pem",
        "ed25519-encipher-decipher-only.pem"})
  {
    const std::string fixture_name = fixture;
    CAPTURE(fixture_name);
    const auto chain = load_certificate_chain(fixture);
    const auto* error =
      "Ed25519 certificate key usage must not include encipherment";
    test_resolve_error(chain, did, error);
    test_resolve_jwk_error(split_x509_cert_bundle(chain), did, error); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
  }

  const auto chain = load_certificate_chain("ed25519-non-repudiation.pem");
  const auto* error =
    "Ed25519 certificate key usage must include digital signature";
  test_resolve_error(chain, did, error);
  test_resolve_jwk_error(split_x509_cert_bundle(chain), did, error); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

TEST_CASE("TestEd25519NonCanonicalKey")
{
  // The leaf public key is y = p (ed ff .. ff 7f), which RFC 8032 section
  // 5.1.3 says must fail to decode. OpenSSL accepts it, so the resolver
  // has to reject it itself. The chain is otherwise valid and verifies.
  const std::string did =
    "did:x509:0:sha256:rmKxLg-DhZIZKJuGUj9MOsXWdwtljpOjBJQm-6Qr62g"
    "::subject:CN:didx509cpp%20Ed25519%20Non-canonical%20Test%20Leaf";
  const auto chain = load_certificate_chain("ed25519-non-canonical-key.pem");
  const auto* error = "non-canonical Ed25519 public key encoding";
  test_resolve_error(chain, did, error);
  test_resolve_jwk_error(split_x509_cert_bundle(chain), did, error); // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)
} // NOLINT(clang-analyzer-cplusplus.NewDeleteLeaks)

class CountingSignatureCache : public SignatureCache
{
public:
  bool contains(const Key& key) noexcept override
  {
    const bool found = keys.contains(key);
    hits += found ? 1 : 0;
    return found;
  }

  void insert(const Key& key, int depth) noexcept override
  {
    keys.insert(key);
    inserted_depths.push_back(depth);
  }

  std::set<Key> keys;
  std::vector<int> inserted_depths;
  size_t hits = 0;
};

// The outcome of resolve_chain(), as either "ok" or the error it throws.
std::string resolve_outcome(
  const std::vector<std::string>& pems,
  const std::string& did,
  bool ignore_time,
  SignatureCache* cache)
{
  try
  {
    const UqSTACK_OF_X509 chain(pems);
    (void)resolve_chain(chain, did, ignore_time, cache);
    return "ok";
  }
  catch (const std::exception& e)
  {
    return e.what();
  }
}

// Whether resolving every specification vector with cache gives the same
// outcome as without. The cache is shared by every vector, as a service would
// share it between requests, so that later vectors also see the entries of
// earlier ones. The second pass sees the entries recorded by the first.
bool cache_preserves_specification_vector_outcomes(SignatureCache& cache)
{
  size_t different_outcomes = 0;
  for (int pass = 0; pass < 2; ++pass)
  {
    for (const auto& vector : specification_test_vectors())
    {
      const auto pems = vector_certificate_chain(vector);
      const auto did = vector.at("input").at("did").get<std::string>();
      const auto cached = resolve_outcome(pems, did, true, &cache);
      const auto uncached = resolve_outcome(pems, did, true, nullptr);
      if (cached != uncached)
      {
        std::cerr << vector.at("id").get<std::string>() << ": with cache \""
                  << cached << "\", without \"" << uncached << "\"\n";
        ++different_outcomes;
      }
    }
  }
  return different_outcomes == 0;
}

TEST_CASE("Signature cache does not change specification vector outcomes")
{
  CountingSignatureCache cache;
  CHECK(cache_preserves_specification_vector_outcomes(cache));
  CHECK(cache.hits > 0);
}

TEST_CASE("Signature cache skips checks already made")
{
  const auto pems =
    split_x509_cert_bundle(load_certificate_chain("ms-code-signing.pem"));
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  CountingSignatureCache cache;

  CHECK(resolve_outcome(pems, did, true, &cache) == "ok");
  // The leaf and intermediate signatures, and the root's self-signature,
  // which is checked because X509_V_FLAG_CHECK_SS_SIGNATURE is set.
  CHECK(cache.inserted_depths == std::vector<int>{2, 1, 0});
  CHECK(cache.hits == 0);

  CHECK(resolve_outcome(pems, did, true, &cache) == "ok");
  CHECK(cache.hits == 3);
  CHECK(cache.inserted_depths.size() == 3);

  // Also through resolve() and resolve_jwk()
  std::string pem_chain;
  for (const auto& pem : pems)
  {
    pem_chain += pem + "\n";
  }
  CHECK(resolve(pem_chain, did, true, &cache) == resolve(pem_chain, did, true));
  CHECK(resolve_jwk(pems, did, true, &cache) == resolve_jwk(pems, did, true));
  CHECK(cache.hits == 9);
  CHECK(cache.inserted_depths.size() == 3);
}

TEST_CASE("Signature cache still enforces validity periods")
{
  const auto& vector =
    specification_test_vector("certificate-validity-periods-are-not-checked");
  const auto did = vector.at("input").at("did").get<std::string>();
  const auto pems = vector_certificate_chain(vector);
  CountingSignatureCache cache;
  REQUIRE(resolve_outcome(pems, did, true, &cache) == "ok");
  REQUIRE(resolve_outcome(pems, did, true, &cache) == "ok");
  REQUIRE(cache.hits > 0);

  const auto uncached = resolve_outcome(pems, did, false, nullptr);
  CHECK(uncached.find("certificate has expired") != std::string::npos);
  CHECK(resolve_outcome(pems, did, false, &cache) == uncached);
}

struct TestKey
{
  std::shared_ptr<EVP_PKEY> pkey{EVP_EC_gen("P-256"), EVP_PKEY_free};
};

void add_test_extension(X509* cert, X509V3_CTX* ctx, int nid, const char* value)
{
  X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, ctx, nid, value);
  CHECKNULL(ext);
  const int rc = X509_add_ext(cert, ext, -1);
  X509_EXTENSION_free(ext);
  CHECK1(rc);
}

struct TestCertificateOptions
{
  bool authority_key_id = true;
  // Defaults to a year ago
  std::optional<time_t> not_before = std::nullopt;
  // Defaults to a year from now
  std::optional<time_t> not_after = std::nullopt;
  // Defaults to what a CA or a leaf needs
  const char* key_usage = nullptr;
  const char* subject_alt_name = nullptr;
  const char* name_constraints = nullptr;
  bool strip_key_parameters = false;
};

// A PEM certificate for subject_key, issued by issuer with signing_key, or
// self-signed if issuer is empty.
std::string make_test_certificate(
  const std::string& cn,
  const TestKey& subject_key,
  const std::string& issuer,
  const TestKey& signing_key,
  bool ca,
  const TestCertificateOptions& options = {})
{
  static long serial = 1;
  constexpr long one_year_s = 365L * 24 * 60 * 60;
  const std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
  X509* x = cert.get();
  CHECK1(X509_set_version(x, X509_VERSION_3));
  CHECK1(ASN1_INTEGER_set(X509_get_serialNumber(x), serial++));
  if (options.not_before.has_value())
  {
    time_t not_before = *options.not_before;
    CHECKNULL(X509_time_adj(X509_getm_notBefore(x), 0, &not_before));
  }
  else
  {
    CHECKNULL(X509_gmtime_adj(X509_getm_notBefore(x), -one_year_s));
  }
  if (options.not_after.has_value())
  {
    time_t not_after = *options.not_after;
    CHECKNULL(X509_time_adj(X509_getm_notAfter(x), 0, &not_after));
  }
  else
  {
    CHECKNULL(X509_gmtime_adj(X509_getm_notAfter(x), one_year_s));
  }
  CHECK1(X509_set_pubkey(x, subject_key.pkey.get()));
  if (options.strip_key_parameters)
  {
    X509_PUBKEY* pub = X509_get_X509_PUBKEY(x);
    ASN1_OBJECT* aobj = nullptr;
    const unsigned char* pk = nullptr;
    int pklen = 0;
    CHECK1(X509_PUBKEY_get0_param(&aobj, &pk, &pklen, nullptr, pub));
    auto* copy = static_cast<unsigned char*>(OPENSSL_memdup(pk, pklen));
    CHECKNULL(copy);
    CHECK1(X509_PUBKEY_set0_param(
      pub, OBJ_dup(aobj), V_ASN1_UNDEF, nullptr, copy, pklen));
  }
  CHECK1(X509_NAME_add_entry_by_txt(
    X509_get_subject_name(x),
    "CN",
    MBSTRING_UTF8,
    std::bit_cast<const unsigned char*>(cn.c_str()),
    -1,
    -1,
    0));
  std::optional<UqX509> issuer_cert;
  if (!issuer.empty())
  {
    issuer_cert.emplace(issuer);
  }
  X509* signer = issuer_cert.has_value() ? static_cast<X509*>(*issuer_cert) : x;
  CHECK1(X509_set_issuer_name(x, X509_get_subject_name(signer)));

  X509V3_CTX ctx;
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, signer, x, nullptr, nullptr, 0);
  add_test_extension(
    x,
    &ctx,
    NID_basic_constraints,
    ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
  const char* default_key_usage =
    ca ? "critical,keyCertSign" : "critical,digitalSignature";
  add_test_extension(
    x,
    &ctx,
    NID_key_usage,
    options.key_usage != nullptr ? options.key_usage : default_key_usage);
  add_test_extension(x, &ctx, NID_subject_key_identifier, "hash");
  if (options.authority_key_id)
  {
    add_test_extension(x, &ctx, NID_authority_key_identifier, "keyid:always");
  }
  if (options.subject_alt_name != nullptr)
  {
    add_test_extension(x, &ctx, NID_subject_alt_name, options.subject_alt_name);
  }
  if (options.name_constraints != nullptr)
  {
    add_test_extension(x, &ctx, NID_name_constraints, options.name_constraints);
  }
  if (X509_sign(x, signing_key.pkey.get(), EVP_sha256()) <= 0)
  {
    throw std::runtime_error("could not sign test certificate");
  }

  UqBIO pem;
  CHECK1(PEM_write_bio_X509(pem, x));
  return pem.to_string();
}

// The same certificate, with the last bit of its signature flipped
std::string with_corrupted_signature(const std::string& pem)
{
  auto der = UqX509(pem).der();
  der.back() ^= 0x01;
  const UqBIO bio(der);
  const std::unique_ptr<X509, decltype(&X509_free)> cert(
    d2i_X509_bio(bio, nullptr), X509_free);
  CHECKNULL(cert.get());
  UqBIO out;
  CHECK1(PEM_write_bio_X509(out, cert.get()));
  return out.to_string();
}

std::string did_for_root(const std::string& root_pem)
{
  return "did:x509:0:sha256:" + to_base64url(sha256(UqX509(root_pem).der())) +
    "::subject:CN:Test%20Leaf";
}

TEST_CASE("Signature cache entries are bound to the certificate and key")
{
  const TestKey root_key;
  const TestKey other_root_key;
  const TestKey intermediate_key;
  const TestKey leaf_key;
  const auto root =
    make_test_certificate("Test Root", root_key, "", root_key, true);
  // Same name as the root, but another key
  const auto other_root = make_test_certificate(
    "Test Root", other_root_key, "", other_root_key, true);
  // Without an authority key identifier, so that path building accepts either
  // root as its issuer and only the signature check tells them apart.
  const auto intermediate = make_test_certificate(
    "Test Intermediate",
    intermediate_key,
    root,
    root_key,
    true,
    {.authority_key_id = false});
  const auto leaf = make_test_certificate(
    "Test Leaf", leaf_key, intermediate, intermediate_key, false);

  const std::vector<std::string> valid = {leaf, intermediate, root};
  CountingSignatureCache cache;
  REQUIRE(resolve_outcome(valid, did_for_root(root), true, &cache) == "ok");
  REQUIRE(resolve_outcome(valid, did_for_root(root), true, &cache) == "ok");
  REQUIRE(cache.hits == 3);

  struct Case
  {
    const char* name;
    std::vector<std::string> pems;
    size_t failing_depth;
  };
  const std::vector<Case> cases = {
    {"leaf signature", {with_corrupted_signature(leaf), intermediate, root}, 0},
    {"intermediate signature",
     {leaf, with_corrupted_signature(intermediate), root},
     1},
    {"root self-signature",
     {leaf, intermediate, with_corrupted_signature(root)},
     2},
    {"intermediate under a root with the same name and another key",
     {leaf, intermediate, other_root},
     1}};
  for (const auto& c : cases)
  {
    CAPTURE(c.name);
    const auto did = did_for_root(c.pems.back());
    const auto uncached = resolve_outcome(c.pems, did, true, nullptr);
    CHECK(uncached.find("certificate signature failure") != std::string::npos);
    CHECK(resolve_outcome(c.pems, did, true, &cache) == uncached);

    // The failed check was not recorded
    const UqX509 subject(c.pems[c.failing_depth]);
    const UqX509 issuer(
      c.pems[std::min(c.failing_depth + 1, c.pems.size() - 1)]);
    SignatureCache::Key key{};
    REQUIRE(signature_cache_key(subject, issuer, key));
    CHECK_FALSE(cache.keys.contains(key));
  }
}

// What a chain verification reports: its result, and every call of the verify
// callback as {ok, error, depth, position of the certificate in the chain}.
struct VerificationReport
{
  int result = 0;
  int error = 0;
  int error_depth = 0;
  std::vector<std::array<int, 4>> callbacks;

  bool operator==(const VerificationReport&) const = default;
};

struct VerifyCallbackState
{
  VerificationReport report;
  bool accept_errors = false;
};

int verify_callback_state_index()
{
  static const int index =
    X509_STORE_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return index;
}

int reporting_verify_callback(int ok, X509_STORE_CTX* ctx)
{
  auto* state = static_cast<VerifyCallbackState*>(
    X509_STORE_CTX_get_ex_data(ctx, verify_callback_state_index()));
  STACK_OF(X509)* chain = X509_STORE_CTX_get0_chain(ctx);
  int position = -1;
  for (int i = 0; i < sk_X509_num(chain); ++i)
  {
    if (sk_X509_value(chain, i) == X509_STORE_CTX_get_current_cert(ctx))
    {
      position = i;
    }
  }
  state->report.callbacks.push_back(
    {ok,
     X509_STORE_CTX_get_error(ctx),
     X509_STORE_CTX_get_error_depth(ctx),
     position});
  return state->accept_errors ? 1 : ok;
}

struct VerificationSettings
{
  unsigned long flags = 0;
  // Whether the verify callback lets verification carry on after an error
  bool accept_errors = false;
  std::optional<time_t> check_time = std::nullopt;
};

// Verifies pems, trusting the last one, with verify_with_signature_cache as
// the last step if cache is given, and with OpenSSL's own otherwise.
VerificationReport report_verification(
  const std::vector<std::string>& pems,
  const VerificationSettings& settings,
  SignatureCache* cache)
{
  const UqSTACK_OF_X509 chain(pems);
  UqX509_STORE store;
  store.add(UqX509(pems.back()));
  const auto target = chain.at(0);
  UqX509_STORE_CTX ctx;
  CHECK1(X509_STORE_CTX_init(ctx, store, target, chain));
  X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx);
  CHECK1(X509_VERIFY_PARAM_set_flags(param, settings.flags));
  if (settings.check_time.has_value())
  {
    X509_VERIFY_PARAM_set_time(param, *settings.check_time);
  }

  VerifyCallbackState state{{}, settings.accept_errors};
  CHECK1(
    X509_STORE_CTX_set_ex_data(ctx, verify_callback_state_index(), &state));
  X509_STORE_CTX_set_verify_cb(ctx, reporting_verify_callback);
  if (cache != nullptr)
  {
    CHECK1(X509_STORE_CTX_set_app_data(ctx, cache));
    X509_STORE_CTX_set_verify(ctx, verify_with_signature_cache);
  }
  state.report.result = X509_verify_cert(ctx);
  state.report.error = X509_STORE_CTX_get_error(ctx);
  state.report.error_depth = X509_STORE_CTX_get_error_depth(ctx);
  return state.report;
}

struct VerificationComparison
{
  size_t different = 0;
  size_t accepted = 0;
  size_t rejected = 0;
  size_t cache_hits = 0;
};

// verify_with_signature_cache is a port of a function internal to OpenSSL, so
// this compares the two directly, including with settings that verify() does
// not use, to find out if they come apart in a later version of OpenSSL.
VerificationComparison compare_verification_with_and_without_cache()
{
  const TestKey root_key;
  const TestKey intermediate_key;
  const TestKey leaf_key;
  const time_t now = time(nullptr);
  const time_t leaf_not_before = now - 3600;
  const time_t leaf_not_after = now + 3600;
  const TestCertificateOptions leaf_options{
    .not_before = leaf_not_before, .not_after = leaf_not_after};
  // Other certificates are valid from a year ago
  constexpr time_t two_years_s = 2 * 365L * 24 * 60 * 60;

  // A leaf, an intermediate and a root, with the one at depth made with options
  const auto make_chain =
    [&](size_t depth, const TestCertificateOptions& options) {
      const auto root = make_test_certificate(
        "Test Root",
        root_key,
        "",
        root_key,
        true,
        depth == 2 ? options : TestCertificateOptions{});
      const auto intermediate = make_test_certificate(
        "Test Intermediate",
        intermediate_key,
        root,
        root_key,
        true,
        depth == 1 ? options : TestCertificateOptions{});
      const auto leaf = make_test_certificate(
        "Test Leaf",
        leaf_key,
        intermediate,
        intermediate_key,
        false,
        depth == 0 ? options : leaf_options);
      return std::vector<std::string>{leaf, intermediate, root};
    };

  const auto valid = make_chain(0, leaf_options);
  std::vector<std::pair<std::string, std::vector<std::string>>> chains = {
    {"valid", valid}, {"without its root", {valid[0], valid[1]}}};
  for (size_t depth = 0; depth < valid.size(); ++depth)
  {
    const auto at = " at depth " + std::to_string(depth);
    auto corrupted = valid;
    corrupted[depth] = with_corrupted_signature(valid[depth]);
    chains.emplace_back("corrupted signature" + at, corrupted);
    chains.emplace_back(
      "expired" + at, make_chain(depth, {.not_after = now - 3600}));
    chains.emplace_back(
      "not yet valid" + at, make_chain(depth, {.not_before = now + 3600}));
    if (depth > 0)
    {
      chains.emplace_back(
        "not allowed to sign certificates" + at,
        make_chain(depth, {.key_usage = "critical,cRLSign"}));
    }
  }

  std::vector<VerificationSettings> all_settings;
  for (const unsigned long partial_chain : {0, X509_V_FLAG_PARTIAL_CHAIN})
  {
    for (const unsigned long self_signature :
         {0, X509_V_FLAG_CHECK_SS_SIGNATURE})
    {
      for (const unsigned long strict : {0, X509_V_FLAG_X509_STRICT})
      {
        for (const bool accept_errors : {false, true})
        {
          const unsigned long flags = partial_chain | self_signature | strict;
          all_settings.push_back({flags, accept_errors});
          all_settings.push_back(
            {flags | X509_V_FLAG_NO_CHECK_TIME, accept_errors});
          // The start and the end of the leaf's validity period, and a second
          // before and after each
          for (const time_t edge : {leaf_not_before, leaf_not_after})
          {
            for (const time_t offset : {-1, 0, 1})
            {
              all_settings.push_back({flags, accept_errors, edge + offset});
            }
          }
          // Before the validity period of every certificate
          all_settings.push_back({flags, accept_errors, now - two_years_s});
        }
      }
    }
  }

  // Shared between all verifications, and warm for the second pass
  CountingSignatureCache cache;
  VerificationComparison comparison;
  for (int pass = 0; pass < 2; ++pass)
  {
    for (const auto& [name, pems] : chains)
    {
      for (const auto& settings : all_settings)
      {
        const auto expected = report_verification(pems, settings, nullptr);
        if (report_verification(pems, settings, &cache) != expected)
        {
          std::cerr << name << ", flags 0x" << std::hex << settings.flags
                    << std::dec << ", accepting errors "
                    << settings.accept_errors << ", at time "
                    << settings.check_time.value_or(0)
                    << ": not as reported by OpenSSL\n";
          ++comparison.different;
        }
        const bool accepted =
          expected.result == 1 && expected.error == X509_V_OK;
        comparison.accepted += accepted ? 1 : 0;
        comparison.rejected += accepted ? 0 : 1;
      }
    }
  }
  comparison.cache_hits = cache.hits;
  return comparison;
}

TEST_CASE("Signature cache verification reports the same as OpenSSL's")
{
  const auto comparison = compare_verification_with_and_without_cache();
  CHECK(comparison.different == 0);
  CHECK(comparison.accepted > 0);
  CHECK(comparison.rejected > 0);
  CHECK(comparison.cache_hits > 0);
}

// A distinct key for each n, with every byte depending on n
SignatureCache::Key test_cache_key(uint32_t n)
{
  const auto digest = sha256(
    {static_cast<uint8_t>(n),
     static_cast<uint8_t>(n >> 8),
     static_cast<uint8_t>(n >> 16),
     static_cast<uint8_t>(n >> 24)});
  SignatureCache::Key key{};
  std::copy(digest.begin(), digest.end(), key.begin());
  std::copy(digest.begin(), digest.end(), key.begin() + digest.size());
  return key;
}

TEST_CASE("Fixed capacity signature cache compares keys in full")
{
  FixedCapacitySignatureCache cache(16);
  CHECK(cache.capacity() == 16);
  const auto key = test_cache_key(0);
  CHECK_FALSE(cache.contains(key));
  // Not even the key that unused entries are initialised with
  CHECK_FALSE(cache.contains(SignatureCache::Key{}));
  // Leaves (depth 0) are not recorded by default
  CHECK_FALSE(cache.should_cache(0));
  CHECK(cache.should_cache(1));
  cache.insert(key, 0);
  CHECK_FALSE(cache.contains(key));
  cache.insert(key, 1);
  CHECK(cache.contains(key));

  // A key that differs in any one byte is another key
  size_t found = 0;
  for (size_t i = 0; i < key.size(); ++i)
  {
    auto other = key;
    other.at(i) ^= 0x01;
    found += cache.contains(other) ? 1 : 0;
  }
  CHECK(found == 0);
  CHECK(cache.contains(key));

  cache.clear();
  CHECK_FALSE(cache.contains(key));
}

TEST_CASE("Fixed capacity signature cache holds at most its capacity")
{
  constexpr uint32_t inserted = 1000;
  for (const size_t capacity : {0, 1, 3, 8, 100})
  {
    FixedCapacitySignatureCache cache(capacity);
    for (uint32_t n = 0; n < inserted; ++n)
    {
      cache.insert(test_cache_key(n), 1);
    }
    size_t held = 0;
    size_t held_of_last_inserted = 0;
    for (uint32_t n = 0; n < inserted; ++n)
    {
      const bool found = cache.contains(test_cache_key(n));
      held += found ? 1 : 0;
      held_of_last_inserted += found && n >= inserted - capacity ? 1 : 0;
    }
    CAPTURE(capacity);
    CHECK(held <= capacity);
    // Not much of it is left unused
    CHECK(held * 10 >= capacity * 9);
    if (capacity <= 8)
    {
      // A key can be held in any of so few entries, so these are exactly the
      // last ones inserted
      CHECK(held_of_last_inserted == capacity);
    }
  }
}

TEST_CASE("Fixed capacity signature cache replaces the least recently used")
{
  // Keys with the same first 8 bytes of both halves can be held in the same 8
  // entries
  const auto key = [](uint8_t n) {
    SignatureCache::Key k{};
    k.back() = n;
    return k;
  };
  FixedCapacitySignatureCache cache(100);
  for (uint8_t n = 1; n <= 8; ++n)
  {
    cache.insert(key(n), 1);
  }
  // 1 is now the most recently used, and 2 the least
  CHECK(cache.contains(key(1)));
  cache.insert(key(9), 1);

  std::vector<uint8_t> held;
  for (uint8_t n = 1; n <= 9; ++n)
  {
    if (cache.contains(key(n)))
    {
      held.push_back(n);
    }
  }
  CHECK(held == std::vector<uint8_t>{1, 3, 4, 5, 6, 7, 8, 9});
}

class CountingFixedCapacitySignatureCache : public FixedCapacitySignatureCache
{
public:
  using FixedCapacitySignatureCache::FixedCapacitySignatureCache;

  bool contains(const Key& key) noexcept override
  {
    const bool found = FixedCapacitySignatureCache::contains(key);
    hits += found ? 1 : 0;
    return found;
  }

  size_t hits = 0;
};

TEST_CASE("Fixed capacity signature cache skips checks already made")
{
  const auto pems =
    split_x509_cert_bundle(load_certificate_chain("ms-code-signing.pem"));
  const auto* did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";

  // By default only issuers (root and intermediate) are cached, not the leaf
  CountingFixedCapacitySignatureCache issuers_only(16);
  CHECK(resolve_outcome(pems, did, true, &issuers_only) == "ok");
  CHECK(issuers_only.hits == 0);
  CHECK(resolve_outcome(pems, did, true, &issuers_only) == "ok");
  CHECK(issuers_only.hits == 2);

  // With cache_leaves = true, all three certificates are cached
  CountingFixedCapacitySignatureCache with_leaves(16, true);
  CHECK(resolve_outcome(pems, did, true, &with_leaves) == "ok");
  CHECK(with_leaves.hits == 0);
  CHECK(resolve_outcome(pems, did, true, &with_leaves) == "ok");
  CHECK(with_leaves.hits == 3);

  // One that holds nothing checks every signature every time
  CountingFixedCapacitySignatureCache empty(0, true);
  CHECK(resolve_outcome(pems, did, true, &empty) == "ok");
  CHECK(resolve_outcome(pems, did, true, &empty) == "ok");
  CHECK(empty.hits == 0);
}

TEST_CASE("Fixed capacity signature cache resists leaf churn by default")
{
  const TestKey root_key;
  const TestKey intermediate_key;
  const auto root =
    make_test_certificate("Test Root", root_key, "", root_key, true);
  const auto intermediate = make_test_certificate(
    "Test Intermediate", intermediate_key, root, root_key, true);
  const auto did = did_for_root(root);

  CountingFixedCapacitySignatureCache cache(8);
  constexpr size_t leaf_count = 32;
  size_t failures = 0;
  for (size_t i = 0; i < leaf_count; ++i)
  {
    const TestKey leaf_key;
    const auto leaf = make_test_certificate(
      "Test Leaf", leaf_key, intermediate, intermediate_key, false);
    failures +=
      resolve_outcome({leaf, intermediate, root}, did, true, &cache) == "ok" ?
      0 :
      1;
  }
  CHECK(failures == 0);
  // Both CA signatures stayed cached across all subsequent unique leaves
  CHECK(cache.hits == 2 * (leaf_count - 1));
}

TEST_CASE("Signature cache still enforces name constraints and key decoding")
{
  const TestKey root_key;
  const TestKey intermediate_key;
  const TestKey leaf_key;
  const auto root =
    make_test_certificate("Test Root", root_key, "", root_key, true);
  const auto constrained_intermediate = make_test_certificate(
    "Test Constrained CA",
    intermediate_key,
    root,
    root_key,
    true,
    {.name_constraints = "critical,permitted;DNS:.example.com"});
  const auto allowed_leaf = make_test_certificate(
    "Test Leaf",
    leaf_key,
    constrained_intermediate,
    intermediate_key,
    false,
    {.subject_alt_name = "DNS:good.example.com"});
  const auto forbidden_leaf = make_test_certificate(
    "Test Leaf",
    leaf_key,
    constrained_intermediate,
    intermediate_key,
    false,
    {.subject_alt_name = "DNS:bad.other.test"});
  const auto did = did_for_root(root);

  CountingSignatureCache cache;
  REQUIRE(
    resolve_outcome(
      {allowed_leaf, constrained_intermediate, root}, did, true, &cache) ==
    "ok");
  REQUIRE(
    resolve_outcome(
      {allowed_leaf, constrained_intermediate, root}, did, true, &cache) ==
    "ok");
  REQUIRE(cache.hits == 3);

  const std::vector<std::string> forbidden_chain = {
    forbidden_leaf, constrained_intermediate, root};
  const auto uncached = resolve_outcome(forbidden_chain, did, true, nullptr);
  CHECK(uncached.find("permitted subtree violation") != std::string::npos);
  CHECK(resolve_outcome(forbidden_chain, did, true, &cache) == uncached);

  // An issuer whose SPKI omits its key parameters cannot decode or enter the
  // cache.
  const auto stripped_intermediate = make_test_certificate(
    "Test Stripped CA",
    intermediate_key,
    root,
    root_key,
    true,
    {.strip_key_parameters = true});
  const auto leaf_under_stripped = make_test_certificate(
    "Test Leaf", leaf_key, stripped_intermediate, intermediate_key, false);
  const std::vector<std::string> stripped_chain = {
    leaf_under_stripped, stripped_intermediate, root};
  CountingSignatureCache stripped_cache;
  const auto stripped_uncached =
    resolve_outcome(stripped_chain, did, true, nullptr);
  CHECK(stripped_uncached != "ok");
  CHECK(
    resolve_outcome(stripped_chain, did, true, &stripped_cache) ==
    stripped_uncached);
  CHECK(stripped_cache.keys.empty());
}

TEST_CASE(
  "Fixed capacity signature cache does not change specification vector "
  "outcomes")
{
  // Small enough that entries are replaced all the time, and large enough to
  // hold them all
  for (const size_t capacity : {2, 4096})
  {
    CountingFixedCapacitySignatureCache cache(capacity);
    CAPTURE(capacity);
    CHECK(cache_preserves_specification_vector_outcomes(cache));
    CHECK(cache.hits > 0);
  }
}

// Each thread has its own, so it needs no lock
CountingFixedCapacitySignatureCache& thread_signature_cache()
{
  thread_local CountingFixedCapacitySignatureCache cache(16);
  return cache;
}

TEST_CASE("Fixed capacity signature cache as a thread_local variable")
{
  const auto pems =
    split_x509_cert_bundle(load_certificate_chain("ms-code-signing.pem"));
  const std::string did =
    "did:x509:0:sha256:hH32p4SXlD8n_HLrk_mmNzIKArVh0KkbCeh6eAftfGE"
    "::subject:CN:Microsoft%20Corporation";
  constexpr size_t thread_count = 4;
  constexpr size_t resolutions = 20;

  std::vector<size_t> failures(thread_count);
  std::vector<size_t> hits(thread_count);
  std::vector<std::thread> threads;
  for (size_t t = 0; t < thread_count; ++t)
  {
    threads.emplace_back([&, t]() {
      for (size_t i = 0; i < resolutions; ++i)
      {
        const auto outcome =
          resolve_outcome(pems, did, true, &thread_signature_cache());
        failures.at(t) += outcome == "ok" ? 0 : 1;
      }
      hits.at(t) = thread_signature_cache().hits;
    });
  }
  for (auto& thread : threads)
  {
    thread.join();
  }

  // Every thread started with nothing recorded, and then found the two CA
  // signatures of the chain on every resolution but its first.
  CHECK(failures == std::vector<size_t>(thread_count, 0));
  CHECK(hits == std::vector<size_t>(thread_count, 2 * (resolutions - 1)));
}
}

int main(int argc, char** argv)
{
  doctest::Context ctx;
  ctx.applyCommandLine(argc, argv);
  for (size_t i = 0; i < argc; i++)
  {
    if (i < argc - 1 && strcmp(argv[i], "--data-dir") == 0)
    {
      test_data_dir() = argv[i + 1];
    }
  }
  return ctx.run();
}
