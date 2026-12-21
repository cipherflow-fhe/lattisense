#include <array>
#include <chrono>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "mpcomm/mpcomm.h"

using namespace std::chrono_literals;

namespace {

const mpcomm::Peers peers{{0, "127.0.0.1:23110"}, {1, "127.0.0.1:23111"}, {2, "127.0.0.1:23112"}};
const std::array<mpcomm::Bytes, 3> payloads{{{'a', 0, 'b'}, {0xff}, {}}};

void run_party(mpcomm::PartyId id) {
    const mpcomm::Endpoint endpoint(id, peers);
    auto original = endpoint.create_task(42);
    auto moved = std::move(original);
    auto task = endpoint.create_task(43);
    task = std::move(moved);
    if (task.party_id() != id || task.party_count() != peers.size()) {
        throw std::runtime_error("task move lost party information");
    }
    try {
        original.broadcast({}, 5s);
        throw std::logic_error("moved-from task accepted a call");
    } catch (const std::runtime_error& err) {
        if (std::string(err.what()).find("moved from") == std::string::npos) {
            throw;
        }
    }

    // Exercise all binding shapes in one uninterrupted session per party.
    const auto exchanged = task.broadcast_and_receive(payloads[id], 5s);
    constexpr mpcomm::ChannelId channel = 7;
    if (id == 0) {
        task.send(std::vector<mpcomm::PartyId>{1, 2}, payloads[0], channel, 5s);
        task.broadcast(payloads[1], 5s);
        if (task.receive_all(channel, 5s) != mpcomm::Messages{{1, payloads[1]}, {2, payloads[2]}}) {
            throw std::runtime_error("receive-all lost sender IDs or empty payload");
        }
    } else {
        const auto directed = task.receive(std::vector<mpcomm::PartyId>{0}, channel, 5s);
        const auto broadcast = task.receive(0, 5s);
        task.send(0, payloads[id], channel, 5s);
        if (directed != mpcomm::Messages{{0, payloads[0]}} || broadcast != payloads[1]) {
            throw std::runtime_error("directed or broadcast payload changed across the C ABI");
        }
    }

    if (id == 2) {
        task.send(1, payloads[2], channel, 5s);
    } else if (id == 1 && task.receive(2, channel, 5s) != payloads[2]) {
        throw std::runtime_error("single-sender receive lost the empty payload");
    }

    // Earlier buffers must remain valid after subsequent CGO calls have returned.
    mpcomm::Messages expected{{0, payloads[0]}, {1, payloads[1]}, {2, payloads[2]}};
    expected.erase(id);
    if (exchanged != expected) {
        throw std::runtime_error("broadcast-and-receive did not preserve binary messages");
    }
}

void check_error_translation() {
    const mpcomm::Endpoint endpoint(0, {{0, "127.0.0.1:0"}, {1, "127.0.0.1:23113"}});
    auto task = endpoint.create_task(1);
    try {
        task.receive(1, 50ms);
        throw std::logic_error("missing sender did not raise a C++ exception");
    } catch (const std::runtime_error& err) {
        if (std::string(err.what()).find("deadline exceeded") == std::string::npos) {
            throw;
        }
    }
}

}  // namespace

int main() {
    try {
        std::array<std::future<void>, payloads.size()> parties;
        for (std::size_t id = 0; id < parties.size(); ++id) {
            parties[id] = std::async(std::launch::async, run_party, id);
        }
        for (auto& party : parties) {
            party.get();
        }
        check_error_translation();
    } catch (const std::exception& err) {
        std::cerr << err.what() << '\n';
        return 1;
    }
}
