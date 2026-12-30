#include "mira/core/system_roots.hpp"

#include "mira/core/platform.hpp"

#if MIRA_PLATFORM_WINDOWS
    #include <windows.h>

    #include <wincrypt.h>

    #include <memory>
    #include <string_view>
#else
    #include <cstdlib>
#endif

namespace Mira::detail {

#if MIRA_PLATFORM_WINDOWS
namespace {

struct StoreDeleter {
    void operator()(void* store) const noexcept { CertCloseStore(store, 0); }
};
using Store = std::unique_ptr<void, StoreDeleter>;

// Windows also keeps roots that are trusted for code signing or time stamping only.
bool allows_server_authentication(PCCERT_CONTEXT certificate) {
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(certificate, 0, nullptr, &size) || size < sizeof(CERT_ENHKEY_USAGE)) return false;
    std::vector<std::byte> storage(size);
    auto* usage = reinterpret_cast<CERT_ENHKEY_USAGE*>(storage.data());
    SetLastError(ERROR_SUCCESS);
    if (!CertGetEnhancedKeyUsage(certificate, 0, usage, &size)) return false;
    // An empty list means every purpose with CRYPT_E_NOT_FOUND, and none otherwise.
    if (usage->cUsageIdentifier == 0) return static_cast<HRESULT>(GetLastError()) == CRYPT_E_NOT_FOUND;
    for (DWORD index = 0; index < usage->cUsageIdentifier; ++index)
        if (std::string_view(usage->rgpszUsageIdentifier[index]) == szOID_PKIX_KP_SERVER_AUTH) return true;
    return false;
}

}  // namespace

std::vector<std::vector<std::byte>> system_root_certificates() {
    std::vector<std::vector<std::byte>> result;
    const Store roots{CertOpenSystemStoreW(0, L"ROOT")};
    if (!roots) return result;
    const Store distrusted{CertOpenSystemStoreW(0, L"Disallowed")};
    PCCERT_CONTEXT entry = nullptr;
    while ((entry = CertEnumCertificatesInStore(roots.get(), entry)) != nullptr) {
        if ((entry->dwCertEncodingType & X509_ASN_ENCODING) == 0 || !allows_server_authentication(entry)) continue;
        if (distrusted) {
            const auto* match = CertFindCertificateInStore(distrusted.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                           CERT_FIND_EXISTING, entry, nullptr);
            if (match) {
                CertFreeCertificateContext(match);
                continue;
            }
        }
        const auto* der = reinterpret_cast<const std::byte*>(entry->pbCertEncoded);
        result.emplace_back(der, der + entry->cbCertEncoded);
    }
    return result;
}

bool environment_defines(const char* name) noexcept {
    // The size includes the terminator, so even an empty value is not zero.
    return GetEnvironmentVariableA(name, nullptr, 0) != 0;
}
#else
std::vector<std::vector<std::byte>> system_root_certificates() {
    return {};
}

bool environment_defines(const char* name) noexcept {
    return std::getenv(name) != nullptr;
}
#endif

}  // namespace Mira::detail
