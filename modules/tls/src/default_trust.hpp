#pragma once

// Private to the TLS and QUIC modules; not installed.

#include "mira/core/system_roots.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace Mira::detail {

/// Trust anchors for a client without an explicit CA file. SSL_CERT_FILE and
/// SSL_CERT_DIR keep their OpenSSL meaning on every platform. Windows has no
/// default certificate file, so its system root store is read instead. Path
/// building and revocation still follow OpenSSL, not the native Windows policy.
inline bool load_default_trust(SSL_CTX* context) {
    if (SSL_CTX_set_default_verify_paths(context) != 1) return false;
    if (environment_defines(X509_get_default_cert_file_env()) ||
        environment_defines(X509_get_default_cert_dir_env()))
        return true;
    X509_STORE* trust = SSL_CTX_get_cert_store(context);
    for (const auto& encoded : system_root_certificates()) {
        const auto* cursor = reinterpret_cast<const unsigned char*>(encoded.data());
        if (X509* certificate = d2i_X509(nullptr, &cursor, static_cast<long>(encoded.size()))) {
            X509_STORE_add_cert(trust, certificate);
            X509_free(certificate);
        }
    }
    // A malformed or duplicate entry is skipped; it is not a configuration failure.
    ERR_clear_error();
    return true;
}

}  // namespace Mira::detail
