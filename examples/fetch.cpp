#include <mira/client/http.hpp>
#include <chrono>
#include <iostream>
#include <string>
#include <utility>

using namespace std::chrono_literals;

Mira::Task<void> fetch(Mira::EventLoop& loop, std::string url, int& exit_code) {
    auto client = Mira::client::HttpClient::create(loop, {});
    if (!client) {
        std::cerr << client.error().message() << '\n';
        co_return;
    }
    auto response = co_await client->get(std::move(url), {.timeout = 5s, .max_response_bytes = 4096});
    if (!response) {
        std::cerr << response.error().message() << '\n';
        co_return;
    }
    std::cout << response->status << ' ' << response->body << '\n';
    exit_code = response->status == 200 ? 0 : 1;
}

int main(int argc, char** argv) {
    auto loop = Mira::EventLoop::create();
    if (!loop) return 1;
    int exit_code = 1;
    const char* url = argc > 1 ? argv[1] : "http://127.0.0.1:8082/";
    if (!loop->run_until_complete(fetch(*loop, url, exit_code))) return 1;
    return exit_code;
}
