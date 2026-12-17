// Compile the same benchmark against installed pre-fetch and current SDKs.
#include <mira/client/http.hpp>
#include <mira/core/version.hpp>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace {
using namespace Mira;
using namespace std::chrono_literals;
using Client = client::HttpClient;
using Samples = std::vector<double>;

double elapsed(Clock::time_point from) {
    return std::chrono::duration<double, std::micro>(Clock::now() - from).count();
}
void report(const char* label, Samples& values) {
    std::sort(values.begin(), values.end());
    const auto percentile = [&](std::size_t p) { return values[(p * values.size() + 99) / 100 - 1]; };
    std::printf("%s n=%zu p50=%.2f p95=%.2f p99=%.2f us\n", label, values.size(),
                percentile(50), percentile(95), percentile(99));
}

Task<bool> exchange(Client& client, std::uint16_t port, bool simple, bool cancel,
                    double& first, double& release) {
    const auto started = Clock::now();
    std::stop_source stop;
    Clock::time_point cancelled{};
    std::size_t count = 0;
    const auto path = cancel ? "/cancel" : "/data";
    auto receive = [&](const http::Response& head, std::span<const std::byte> part) -> Result<void> {
        if (head.status != 200) return fail(Errc::internal);
        if (!count) first = elapsed(started);
        count += part.size();
        if (cancel) {
            cancelled = Clock::now();
            stop.request_stop();
        }
        return {};
    };
    bool correct = false;
#if MIRA_VERSION >= MIRA_VERSION_NUMBER(1, 6, 0)
    if (simple) {
        auto result = co_await client.stream({.url = "http://127.0.0.1:" + std::to_string(port) + path},
            receive, {.stop = stop.get_token(), .deadline = started + 5s});
        correct = cancel ? (!result && result.error() == Errc::cancelled) : result.has_value();
    } else
#else
    if (simple) co_return false;
#endif
    {
        auto lease = co_await client.acquire("127.0.0.1", port,
            {.stop = stop.get_token(), .deadline = started + 5s});
        if (!lease) co_return false;
        http::Request req;
        req.target = path;
        if (!(co_await lease->start(std::move(req)))) co_return false;
        auto head = lease->response();
        if (!head) co_return false;
        for (;;) {
            auto part = co_await lease->read_body();
            if (!part) { correct = cancel && part.error() == Errc::cancelled; break; }
            if (part->empty()) { correct = !cancel && lease->recycle().has_value(); break; }
            if (!receive(*head, *part)) co_return false;
        }
    }
    if (cancel) release = elapsed(cancelled);
    co_return correct && count == (cancel ? 1u : 4096u) && (!cancel || !client.active_and_idle());
}

Task<void> measure(EventLoop& loop, std::uint16_t port, bool simple, bool& good) {
    ResourceBudget input{65536}, slots{1};
    client::Options options;
    options.http.input_budget = input;
    options.admission_budget = slots;
    options.max_connections_per_origin = 1;
    Samples cold, warm, first, release;
    for (int group = 0; group < 100; ++group) {
        auto c = Client::create(loop, {}, options);
        if (!c) co_return;
        for (int index = 0; index <= 20; ++index) {
            double ttfb = 0, unused = 0;
            const auto start = Clock::now();
            if (!(co_await exchange(*c, port, simple, false, ttfb, unused))) co_return;
            (index == 0 ? cold : warm).push_back(elapsed(start));
            if (index != 0) first.push_back(ttfb);
            if (c->idle() != 1 || c->active_and_idle() != 1) co_return;
        }
        double unused = 0, time = 0;
        if (!(co_await exchange(*c, port, simple, true, unused, time))) co_return;
        if (slots.used() || input.used()) co_return;
        release.push_back(time);
    }
    std::printf("SDK=%s mode=%s concurrency=1 body=4096 slots_peak=%zu input_peak=%zu final_slots=%zu final_input=%zu\n",
                MIRA_VERSION_STRING, simple ? "stream" : "session", slots.stats().peak, input.stats().peak,
                slots.used(), input.used());
    report("cold", cold); report("warm", warm); report("warm_first_body", first); report("cancel_release", release);
    good = true;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const std::string_view mode{argv[1]}, text{argv[2]};
    std::uint16_t port{};
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, port);
    if (parsed.ec != std::errc{} || parsed.ptr != end || !port || (mode != "session" && mode != "stream")) return 2;
    auto loop = Mira::EventLoop::create();
    bool good = false;
    if (!loop || !loop->run_until_complete(measure(*loop, port, mode == "stream", good)) ||
        !good || loop->outstanding()) return 1;
    return 0;
}
