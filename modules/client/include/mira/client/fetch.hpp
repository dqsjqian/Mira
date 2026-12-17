#pragma once

#include "mira/client/redirect.hpp"

#include <chrono>
#include <concepts>
#include <cstddef>
#include <functional>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>

namespace Mira::client {

/// One HTTP/1.1 exchange. The URL, headers and binary-safe body are owned by the task.
struct FetchRequest {
    std::string url;
    http::Method method = http::Method::get;
    http::HeaderMap headers{};
    std::string body{};
};

struct FetchOptions {
    /// Measured from first execution. The earliest of timeout, deadline and client policy wins.
    std::optional<Clock::duration> timeout{};
    std::stop_token stop{};
    std::optional<Clock::time_point> deadline{};
    /// Additional per-response bound, never an override of the parser's limits.
    std::size_t max_response_bytes = 1024 * 1024;
};

struct BufferedResponse {
    unsigned status = 0;
    http::HeaderMap headers{};
    std::string body{};
};

/// The head and bytes are borrowed until the sink returns or its task completes.
/// A sink runs on the owning loop. Failure stops the exchange without recycling it.
template<class Sink>
concept ResponseSink = requires(Sink& sink, const http::Response& head, std::span<const std::byte> data) {
    requires std::same_as<decltype(sink(head, data)), Result<void>> ||
             std::same_as<decltype(sink(head, data)), Task<Result<void>>>;
};

namespace detail {

inline Result<RedirectTarget> fetch_target(std::string_view url, std::string_view scheme) {
    const auto split = url.find("://");
    if (split == std::string_view::npos || split != scheme.size() || lower_ascii(url.substr(0, split)) != scheme ||
        (scheme != "http" && scheme != "https")) return fail(Errc::invalid_argument);
    const auto rest = url.substr(split + 3);
    const auto authority = rest.substr(0, rest.find_first_of("/?#"));
    if (authority.empty() || authority.ends_with(':') ||
        authority.find_first_of("@%\\") != std::string_view::npos || !valid_target_chars(authority))
        return fail(Errc::invalid_argument);
    if (authority.starts_with('[')) {
        const auto end = authority.find(']');
        if (end == std::string_view::npos || authority.substr(1, end - 1).find(':') == std::string_view::npos)
            return fail(Errc::invalid_argument);
    }
    // Reuse the redirect authority parser, but preserve the original request path and query.
    auto target = resolve_redirect_location(scheme, {}, 1, "/", url.substr(0, split + 3 + authority.size()));
    if (!target) return fail(target.error());
    auto path = rest.substr(authority.size());
    path = path.substr(0, path.find('#'));
    if (!valid_target_chars(path) || path.find('\\') != std::string_view::npos)
        return fail(Errc::invalid_argument);
    if (path.starts_with('/')) target->target.assign(path);
    else target->target.append(path);
    return target;
}

inline Error fetch_budget(const OperationOptions& io) {
    if (io.stop.stop_requested()) return make_error_code(Errc::cancelled);
    if (io.deadline && Clock::now() >= *io.deadline) return make_error_code(Errc::timed_out);
    return {};
}

struct CollectBody {
    std::string data{};
    Result<void> operator()(const http::Response&, std::span<const std::byte> chunk) {
        if (chunk.size() > data.max_size() - data.size()) return fail(Errc::limit_exceeded);
        data.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }
};

template<class Acquire, ResponseSink Sink>
Task<Result<http::Response>> stream_response(Acquire acquire, std::string_view scheme,
                                            FetchRequest request, Sink sink, FetchOptions options) {
    OperationOptions io{.stop = options.stop, .deadline = options.deadline};
    if (options.timeout) {
        const auto now = Clock::now();
        if (*options.timeout < Clock::duration::zero()) co_return fail(Errc::invalid_argument);
        const auto until = now > Clock::time_point::max() - *options.timeout
                         ? Clock::time_point::max() : now + *options.timeout;
        if (!io.deadline || until < *io.deadline) io.deadline = until;
    }
    if (auto error = fetch_budget(io)) co_return fail(error);
    auto target = fetch_target(request.url, scheme);
    if (!target) co_return fail(target.error());
    auto lease = co_await acquire(std::move(target->host), target->port, io);
    if (!lease) co_return fail(lease.error());
    http::Request head;
    head.method = request.method;
    head.target = std::move(target->target);
    head.headers = std::move(request.headers);
    auto started = co_await lease->start(std::move(head), std::as_bytes(std::span{request.body}));
    if (!started) co_return fail(started.error());
    auto response = lease->response();
    if (!response) co_return fail(response.error());
    auto remaining = options.max_response_bytes;
    if (response->body_kind == http::BodyKind::length && response->content_length > remaining)
        co_return fail(Errc::limit_exceeded);
    for (;;) {
        auto part = co_await lease->read_body();
        if (!part) co_return fail(part.error());
        if (part->empty()) break;
        if (part->size() > remaining) co_return fail(Errc::limit_exceeded);
        remaining -= part->size();
        const auto& metadata = *response;
        Result<void> consumed;
        if constexpr (std::same_as<decltype(sink(metadata, *part)), Result<void>>)
            consumed = sink(metadata, *part);
        else
            consumed = co_await sink(metadata, *part);
        if (!consumed) co_return fail(consumed.error());
        if (auto error = fetch_budget(io)) co_return fail(error);
    }
    if (auto error = fetch_budget(io)) co_return fail(error);
    if (lease->reusable()) static_cast<void>(lease->recycle());
    co_return response;
}

template<class Acquire>
Task<Result<BufferedResponse>> buffer_response(Acquire acquire, std::string_view scheme,
                                              FetchRequest request, FetchOptions options) {
    CollectBody body;
    auto response = co_await stream_response(std::move(acquire), scheme, std::move(request), std::ref(body), options);
    if (!response) co_return fail(response.error());
    co_return BufferedResponse{response->status, std::move(response->headers), std::move(body.data)};
}

}  // namespace detail
}  // namespace Mira::client
