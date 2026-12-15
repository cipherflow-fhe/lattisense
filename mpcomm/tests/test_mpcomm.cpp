#include <atomic>
#include <chrono>
#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "mpcomm/mpcomm.h"

using namespace std::chrono_literals;

int main() {
    try {
        constexpr std::size_t party_count = 3;
        const mpcomm::Peers peers{{0, "127.0.0.1:23110"}, {1, "127.0.0.1:23111"}, {2, "127.0.0.1:23112"}};
        const mpcomm::Endpoint a(0, peers), b(1, peers), c(2, peers);
        const mpcomm::Endpoint* endpoints[party_count] = {&a, &b, &c};
        std::unique_ptr<mpcomm::Task> tasks[party_count];
        for (std::size_t i = 1; i < party_count; ++i) {
            tasks[i] = std::make_unique<mpcomm::Task>(endpoints[i]->create_task(42));
        }
        tasks[0] = std::make_unique<mpcomm::Task>(a.create_task(42));

        const mpcomm::Bytes payloads[party_count] = {{'a', 0, 'b'}, {0xff}, {}};
        const mpcomm::Bytes second_payloads[party_count] = {{'A'}, {'B'}, {'C'}};
        mpcomm::Messages first_results[party_count];
        mpcomm::Messages second_results[party_count];
        std::exception_ptr errors[party_count]{};
        std::atomic<bool> first_started = false;
        std::atomic<bool> first_done = false;
        std::thread parties[party_count];
        parties[0] = std::thread([&] {
            first_started = true;
            try {
                first_results[0] = tasks[0]->broadcast_and_receive(payloads[0], 5s);
                second_results[0] = tasks[0]->broadcast_and_receive(second_payloads[0], 5s);
            } catch (...) { errors[0] = std::current_exception(); }
            first_done = true;
        });
        while (!first_started) {
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(100ms);
        const bool completed_before_registration = first_done;

        for (std::size_t i = 1; i < party_count; ++i) {
            parties[i] = std::thread([&, i] {
                try {
                    first_results[i] = tasks[i]->broadcast_and_receive(payloads[i], 5s);
                    second_results[i] = tasks[i]->broadcast_and_receive(second_payloads[i], 5s);
                } catch (...) { errors[i] = std::current_exception(); }
            });
        }
        for (auto& party : parties) {
            party.join();
        }
        if (completed_before_registration) {
            throw std::runtime_error("broadcast-and-receive completed before the other tasks registered");
        }
        for (const auto& error : errors) {
            if (error != nullptr) {
                std::rethrow_exception(error);
            }
        }
        for (std::size_t i = 0; i < party_count; ++i) {
            auto expected = mpcomm::Messages{{0, payloads[0]}, {1, payloads[1]}, {2, payloads[2]}};
            expected.erase(i);
            if (first_results[i] != expected) {
                throw std::runtime_error("broadcast-and-receive did not return exactly the remote payloads");
            }
            auto expected_second =
                mpcomm::Messages{{0, second_payloads[0]}, {1, second_payloads[1]}, {2, second_payloads[2]}};
            expected_second.erase(i);
            if (second_results[i] != expected_second || tasks[i]->next_round() != 2) {
                throw std::runtime_error("second broadcast-and-receive returned wrong payloads or round progress");
            }
        }
        mpcomm::Messages targeted_results[party_count];
        std::exception_ptr targeted_errors[party_count]{};
        std::thread targeted_parties[party_count];
        targeted_parties[0] = std::thread([&] {
            try {
                tasks[0]->send(std::vector<mpcomm::PartyId>{1, 2}, {'S'}, 5s);
            } catch (...) { targeted_errors[0] = std::current_exception(); }
        });
        targeted_parties[1] = std::thread([&] {
            try {
                targeted_results[1] = tasks[1]->receive(mpcomm::PartyId{0}, 5s);
            } catch (...) { targeted_errors[1] = std::current_exception(); }
        });
        targeted_parties[2] = std::thread([&] {
            try {
                targeted_results[2] = tasks[2]->receive(std::vector<mpcomm::PartyId>{0}, 5s);
            } catch (...) { targeted_errors[2] = std::current_exception(); }
        });
        for (auto& party : targeted_parties) {
            party.join();
        }
        for (const auto& error : targeted_errors) {
            if (error != nullptr) {
                std::rethrow_exception(error);
            }
        }
        if (targeted_results[1] != mpcomm::Messages{{0, {'S'}}} ||
            targeted_results[2] != mpcomm::Messages{{0, {'S'}}}) {
            throw std::runtime_error("recipient-list send or sender-list receive returned the wrong message");
        }

        for (std::size_t i = 0; i < party_count; ++i) {
            targeted_errors[i] = nullptr;
        }
        targeted_parties[0] = std::thread([&] {
            try {
                tasks[0]->broadcast({'B'}, 5s);
            } catch (...) { targeted_errors[0] = std::current_exception(); }
        });
        targeted_parties[1] = std::thread([&] {
            try {
                targeted_results[1] = tasks[1]->receive(mpcomm::PartyId{0}, 5s);
            } catch (...) { targeted_errors[1] = std::current_exception(); }
        });
        targeted_parties[2] = std::thread([&] {
            try {
                targeted_results[2] = tasks[2]->receive(mpcomm::PartyId{0}, 5s);
            } catch (...) { targeted_errors[2] = std::current_exception(); }
        });
        for (auto& party : targeted_parties) {
            party.join();
        }
        for (const auto& error : targeted_errors) {
            if (error != nullptr) {
                std::rethrow_exception(error);
            }
        }
        if (targeted_results[1] != mpcomm::Messages{{0, {'B'}}} ||
            targeted_results[2] != mpcomm::Messages{{0, {'B'}}}) {
            throw std::runtime_error("broadcast or targeted receive returned the wrong message");
        }

        for (std::size_t i = 0; i < party_count; ++i) {
            targeted_errors[i] = nullptr;
        }
        targeted_parties[0] = std::thread([&] {
            try {
                targeted_results[0] = tasks[0]->receive(5s);
            } catch (...) { targeted_errors[0] = std::current_exception(); }
        });
        targeted_parties[1] = std::thread([&] {
            try {
                tasks[1]->send(mpcomm::PartyId{0}, {'1'}, 5s);
            } catch (...) { targeted_errors[1] = std::current_exception(); }
        });
        targeted_parties[2] = std::thread([&] {
            try {
                tasks[2]->send(std::vector<mpcomm::PartyId>{0}, {'2'}, 5s);
            } catch (...) { targeted_errors[2] = std::current_exception(); }
        });
        for (auto& party : targeted_parties) {
            party.join();
        }
        for (const auto& error : targeted_errors) {
            if (error != nullptr) {
                std::rethrow_exception(error);
            }
        }
        if (targeted_results[0] != mpcomm::Messages{{1, {'1'}}, {2, {'2'}}}) {
            throw std::runtime_error("all-peer receive or scalar send returned the wrong messages");
        }
        for (const auto& task : tasks) {
            if (task->next_round() != 5) {
                throw std::runtime_error("standalone communication operation advanced the wrong round");
            }
        }

        auto missing = a.create_task(43);
        const auto begin = std::chrono::steady_clock::now();
        try {
            missing.broadcast_and_receive({}, 200ms);
            throw std::logic_error("broadcast-and-receive unexpectedly succeeded without all participants");
        } catch (const std::runtime_error& err) {
            const auto elapsed = std::chrono::steady_clock::now() - begin;
            if (std::string(err.what()).find("deadline exceeded") == std::string::npos || elapsed < 200ms ||
                elapsed > 2s) {
                throw;
            }
        }
        if (missing.next_round() != 0) {
            throw std::runtime_error("timed out broadcast-and-receive changed successful round progress");
        }
        try {
            missing.broadcast_and_receive({}, 200ms);
            throw std::logic_error("broadcast-and-receive unexpectedly retried a timed out round");
        } catch (const std::runtime_error& err) {
            if (std::string(err.what()).find("must follow the previous communication round") == std::string::npos) {
                throw;
            }
        }
        if (missing.next_round() != 0) {
            throw std::runtime_error("rejected retry changed successful round progress");
        }

        const mpcomm::Peers cancel_peers{{0, "127.0.0.1:23113"}, {1, "127.0.0.1:23114"}};
        auto endpoint = std::make_unique<mpcomm::Endpoint>(0, cancel_peers);
        auto cancelled = endpoint->create_task(44);
        std::atomic<bool> cancel_started = false;
        std::atomic<bool> cancel_done = false;
        std::exception_ptr cancel_error;
        std::thread pending([&] {
            cancel_started = true;
            try {
                cancelled.broadcast_and_receive({}, 5s);
            } catch (...) { cancel_error = std::current_exception(); }
            cancel_done = true;
        });
        while (!cancel_started) {
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(100ms);
        const bool completed_before_close = cancel_done;
        endpoint.reset();
        pending.join();
        if (completed_before_close) {
            throw std::runtime_error("broadcast-and-receive completed before the endpoint closed");
        }
        if (cancel_error == nullptr) {
            throw std::logic_error("broadcast-and-receive unexpectedly succeeded after endpoint closed");
        }
        try {
            std::rethrow_exception(cancel_error);
        } catch (const std::runtime_error& err) {
            if (std::string(err.what()).find("context canceled") == std::string::npos) {
                throw;
            }
        }
    } catch (const std::exception& err) {
        std::cerr << err.what() << '\n';
        return 1;
    }
}
