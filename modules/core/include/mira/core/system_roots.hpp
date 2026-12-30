#pragma once

#include <cstddef>
#include <vector>

// Internal to the TLS and QUIC modules. Protocol modules do not talk to the
// operating system, so the platform side of default trust lives in core.
namespace Mira::detail {

/// DER certificates that Windows trusts for server authentication, without those it
/// explicitly distrusts. Empty on other platforms: they keep the same anchors in
/// files, which the TLS library reads itself.
[[nodiscard]] std::vector<std::vector<std::byte>> system_root_certificates();

/// Whether the process environment defines a variable, even as an empty value.
[[nodiscard]] bool environment_defines(const char* name) noexcept;

}  // namespace Mira::detail
