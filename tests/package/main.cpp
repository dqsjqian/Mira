// Uses the published libraries from an independent project. Without arguments every
// component runs offline; with a URL, HTTP/1.1 and HTTP/2 requests rely on the default
// trust anchors, and --expect-untrusted requires certificate verification to fail.
#include <mira/client/http2.hpp>
#include <mira/client/http3.hpp>
#include <mira/client/https.hpp>
#include <mira/dns/dnssec.hpp>
#include <mira/mqtt/session.hpp>
#include <mira/tls/error.hpp>
#include <mira/ws/compression.hpp>

#include <chrono>
#include <cstddef>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>

using namespace std::chrono_literals;

namespace {

bool check(bool condition, std::string_view name) {
    std::cout << (condition ? "ok      " : "FAILED  ") << name << '\n';
    return condition;
}

bool websocket() {
    Mira::ws::CompressionParameters parameters;
    parameters.enabled = true;
    auto encoder = Mira::ws::DeflateEncoder::create(Mira::ws::Role::client, parameters);
    if (!encoder) return false;
    Mira::ws::Frame frame;
    frame.payload.assign(1024, std::byte{0x61});
    const auto compressed = encoder->encode(frame);
    return compressed && compressed->compressed && compressed->payload.size() < frame.payload.size();
}

bool mqtt() {
    Mira::mqtt::ClientOptions options;
    options.client_id = "consumer";
    auto session = Mira::mqtt::Session::create(options);
    if (!session || !session->connect(0)) return false;
    const auto decoded = Mira::mqtt::decode(session->take_output(0), Mira::mqtt::Version::v5, Mira::mqtt::Role::server);
    return decoded && decoded->packet;
}

bool dnssec() {
    const auto owner = Mira::dns::Name::parse("example.test");
    Mira::dns::dnssec::Dnskey key;
    key.flags = 257;
    key.algorithm = 15;
    key.public_key.resize(32);
    const auto digest = Mira::dns::dnssec::make_ds(*owner, key);
    return digest && digest->digest.size() == 32;
}

// The first flight needs ngtcp2, its OpenSSL adapter and a loaded trust store.
bool quic() {
    Mira::quic::Options options;
    options.local = *Mira::transport::Endpoint::parse("127.0.0.1", 40000);
    options.remote = *Mira::transport::Endpoint::parse("127.0.0.1", 443);
    options.peer_name = "localhost";
    auto engine = Mira::quic::Engine::client(std::move(options), 1);
    if (!engine) return false;
    const auto initial = engine->poll(1);
    return initial && initial->size() >= 1200;
}

struct Outcome {
    bool completed = false;
    bool untrusted = false;
    std::string detail;
    void failed(const Mira::Error& error) {
        untrusted = error == Mira::tls::Errc::certificate_verify_failed;
        detail = error.message();
    }
};

Mira::Task<void> http1(Mira::EventLoop& loop, std::string host, Outcome& outcome) {
    auto factory = Mira::client::HttpsFactory::create();
    if (!factory) co_return outcome.failed(factory.error());
    auto client = Mira::client::HttpsClient::create(loop, std::move(*factory));
    if (!client) co_return outcome.failed(client.error());
    const auto response = co_await client->get("https://" + host + "/", {.timeout = 30s, .max_response_bytes = 8 * 1024 * 1024});
    if (!response) co_return outcome.failed(response.error());
    outcome.completed = true;
    outcome.detail = std::to_string(response->status);
}

Mira::Task<void> http2(Mira::EventLoop& loop, std::string host, Outcome& outcome) {
    auto factory = Mira::client::Http2Factory::create();
    if (!factory) co_return outcome.failed(factory.error());
    auto client = Mira::client::Http2Client::create(loop, std::move(*factory));
    if (!client) co_return outcome.failed(client.error());
    const auto response = co_await client->request(
        host, 443, {{":method", "GET"}, {":scheme", "https"}, {":path", "/robots.txt"}, {"user-agent", "mira-package-test"}},
        {}, {.deadline = Mira::Clock::now() + 30s});
    if (response) {
        outcome.completed = true;
        for (const auto& field : response->headers)
            if (field.name == ":status") outcome.detail = field.value;
    } else {
        outcome.failed(response.error());
    }
    co_await client->close();
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 1) {
        const bool results[] = {check(websocket(), "WebSocket compression"), check(mqtt(), "MQTT session"),
                                check(dnssec(), "DNSSEC digest"), check(quic(), "QUIC first flight")};
        for (const bool passed : results)
            if (!passed) return 1;
        return 0;
    }
    const bool untrusted = std::string_view(argv[1]) == "--expect-untrusted";
    const std::string host = argv[untrusted ? 2 : 1];
    auto loop = Mira::EventLoop::create();
    if (!loop) return 2;
    bool passed = true;
    for (const auto& [name, request] : {std::pair{"HTTPS over HTTP/1.1", &http1}, std::pair{"HTTPS over HTTP/2", &http2}}) {
        Outcome outcome;
        if (!loop->run_until_complete(request(*loop, host, outcome))) return 2;
        const bool expected = untrusted ? outcome.untrusted : outcome.completed;
        passed = check(expected, std::string(name) + " " + host + ": " + outcome.detail) && passed;
    }
    return passed ? 0 : 1;
}
