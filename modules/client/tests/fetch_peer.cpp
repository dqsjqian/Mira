#include <mira/client/http.hpp>
#include <mira/core/task_scope.hpp>
#ifdef MIRA_CLIENT_TEST_TLS
#include <mira/client/https.hpp>
#endif

#include <charconv>
#include <chrono>
#include <cstdio>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>

using namespace Mira;
using namespace Mira::client;
using namespace std::chrono_literals;

namespace {
#define REQUIRE(expr) do { if (!(expr)) { std::fprintf(stderr, "fetch check %d: %s\n", __LINE__, #expr); co_return; } } while (false)

#ifdef MIRA_CLIENT_TEST_TLS
using Client = HttpsClient;
#else
using Client = HttpClient;
#endif

Task<void> exercise(EventLoop& loop, Client& original, std::uint16_t port, bool& passed) {
    const auto base = std::string{Client::scheme()} + "://127.0.0.1:" + std::to_string(port);
    const auto other = Client::scheme() == "http" ? "https" : "http";
    auto mismatch = co_await original.get(std::string{other} + "://127.0.0.1/localhost");
    REQUIRE(!mismatch && mismatch.error() == Errc::invalid_argument);
    auto invalid = co_await original.get(base + "/", {.timeout = -1ms});
    REQUIRE(!invalid && invalid.error() == Errc::invalid_argument);
    auto expired = co_await original.get(base, {.timeout = 0ms});
    REQUIRE(!expired && expired.error() == Errc::timed_out);
    auto prior = co_await original.get(base, {.timeout = 5s, .deadline = Clock::now()});
    REQUIRE(!prior && prior.error() == Errc::timed_out);
    std::stop_source stopped;
    stopped.request_stop();
    auto cancelled = co_await original.get(base, {.stop = stopped.get_token()});
    REQUIRE(!cancelled && cancelled.error() == Errc::cancelled && original.active_and_idle() == 0);

    auto lazy = original.get(base + "/ok?q=42#ignored", {.timeout = 5s, .max_response_bytes = 2});
    auto client = std::move(original);
    auto first = co_await std::move(lazy);
    REQUIRE(first && first->status == 200 && first->body == "ok" && client.idle() == 1);
    const auto id = first->headers.get("X-Connection");
    REQUIRE(id && !id->empty());
    auto second = co_await client.get(base + "/ok");
    REQUIRE(second && second->body == "ok" && second->headers.get("X-Connection") == id);
    auto missing = co_await client.get(base + "/missing");
    REQUIRE(missing && missing->status == 404 && missing->body == "none");
    auto redirect = co_await client.get(base + "/go");
    REQUIRE(redirect && redirect->status == 302 && redirect->headers.get("Location") == "/ok");
    auto empty = co_await client.get(base + "/empty", {.max_response_bytes = 0});
    REQUIRE(empty && empty->status == 204 && empty->body.empty());
    FetchRequest post{.url = base + "/echo", .method = http::Method::post, .body = std::string{"a\0b", 3}};
    post.headers.append("Content-Type", "application/octet-stream");
    auto pending = client.request(std::move(post));
    auto echoed = co_await std::move(pending);
    REQUIRE(echoed && echoed->status == 200 && echoed->body == std::string("a\0b", 3));

    std::string received;
    auto async_sink = [&](const http::Response& head, std::span<const std::byte> bytes) -> Task<Result<void>> {
        if (head.status != 200 || bytes.empty()) co_return fail(Errc::internal);
        co_await loop.yield();
        received.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        co_return Result<void>{};
    };
    auto stream = co_await client.stream({.url = base + "/chunks"}, async_sink, {.max_response_bytes = 4});
    REQUIRE(stream && stream->status == 200 && received == "abcd" && client.idle() == 1);
    auto large = co_await client.get(base + "/large", {.max_response_bytes = 8});
    REQUIRE(!large && large.error() == Errc::limit_exceeded && client.active_and_idle() == 0);
    received.clear();
    auto overflow = co_await client.stream({.url = base + "/chunks"}, async_sink, {.max_response_bytes = 3});
    REQUIRE(!overflow && overflow.error() == Errc::limit_exceeded && received.size() <= 3);
    REQUIRE(client.active_and_idle() == 0);
    auto broken = co_await client.get(base + "/bad");
    REQUIRE(!broken && client.active_and_idle() == 0);
    auto late = co_await client.get(base + "/stall", {.timeout = 1200ms});
    REQUIRE(!late && late.error() == Errc::timed_out && client.active_and_idle() == 0);

    std::stop_source stop;
    auto cancel = [&](const http::Response&, std::span<const std::byte>) -> Result<void> {
        stop.request_stop();
        return {};
    };
    auto interrupted = co_await client.stream({.url = base + "/partial"}, cancel,
                                              {.timeout = 5s, .stop = stop.get_token()});
    REQUIRE(!interrupted && interrupted.error() == Errc::cancelled && client.active_and_idle() == 0);
    auto reject = [](const http::Response&, std::span<const std::byte>) -> Result<void> {
        return fail(Errc::would_block);
    };
    auto rejected = co_await client.stream({.url = base + "/ok"}, reject);
    REQUIRE(!rejected && rejected.error() == Errc::would_block && client.active_and_idle() == 0);
    auto throwing = [](const http::Response&, std::span<const std::byte>) -> Result<void> { throw 42; };
    bool caught = false;
    try { static_cast<void>(co_await client.stream({.url = base + "/ok"}, throwing)); }
    catch (int value) { caught = value == 42; }
    REQUIRE(caught && client.active_and_idle() == 0);
    auto recovered = co_await client.get(base + "/ok");
    REQUIRE(recovered && recovered->body == "ok" && recovered->headers.get("X-Connection") != id);
    auto closing = co_await client.get(base + "/close");
    REQUIRE(closing && closing->body == "ok" && client.active_and_idle() == 0);
    auto closed_task = client.get(base + "/ok");
    client.close();
    auto closed = co_await std::move(closed_task);
    REQUIRE(!closed && closed.error() == Errc::cancelled && client.active_and_idle() == 0);
    passed = true;
}

#ifdef MIRA_CLIENT_TEST_TLS
Task<void> untrusted(Client& client, std::uint16_t port, bool& passed) {
    auto value = co_await client.get("https://127.0.0.1:" + std::to_string(port) + "/ok", {.timeout = 5s});
    passed = !value && value.error() == tls::Errc::certificate_verify_failed && client.active_and_idle() == 0;
}
#endif
}  // namespace

int main(int argc, char** argv) {
#ifdef MIRA_CLIENT_TEST_TLS
    if (argc != 4) return 2;
#else
    if (argc != 2) return 2;
#endif
    const std::string_view text{argv[1]};
    std::uint16_t port{};
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, port);
    if (parsed.ec != std::errc{} || parsed.ptr != end || port == 0) return 2;
    auto loop = EventLoop::create();
    if (!loop) return 3;
    ResourceBudget slots{1};
    {
        Options options;
        options.admission_budget = slots;
        options.max_connections_per_origin = 1;
        options.http.request_timeout = 8s;
#ifdef MIRA_CLIENT_TEST_TLS
        auto wrong = HttpsFactory::create({.ca_file = argv[3]});
        if (!wrong) return 4;
        auto bad = Client::create(*loop, std::move(*wrong), options);
        bool refused = false;
        if (!bad || !loop->run_until_complete(untrusted(*bad, port, refused)) || !refused) return 5;
        auto factory = HttpsFactory::create({.ca_file = argv[2]});
        if (!factory) return 6;
        auto client = Client::create(*loop, std::move(*factory), options);
#else
        auto client = Client::create(*loop, {}, options);
#endif
        bool done = false;
        if (!client || !loop->run_until_complete(exercise(*loop, *client, port, done)) || !done) return 7;
    }
    if (slots.used() != 0 || loop->outstanding() != 0) return 8;
    return 0;
}
