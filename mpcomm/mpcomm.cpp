#include "mpcomm/mpcomm.h"

#include <algorithm>
#include <array>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>

#include "libmpcomm_go.h"

namespace mpcomm {
namespace {

    constexpr std::uint64_t sync_channel_bit = std::uint64_t{1} << 63;

    void check_error(char* error) {
        if (error != nullptr) {
            const std::unique_ptr<char, decltype(&MpCommFreeError)> owned(error, MpCommFreeError);
            throw std::runtime_error(owned.get());
        }
    }

    Messages unpack_messages(const MpCommMessages& reply) {
        Messages messages;
        for (std::size_t i = 0; i < reply.size; ++i) {
            const auto& message = reply.data[i];
            auto& bytes = messages[message.party];
            if (message.size != 0) {
                bytes.assign(message.data, message.data + message.size);
            }
        }
        return messages;
    }

}  // namespace

Endpoint::Endpoint(PartyId local_id, const Peers& peers) : _party_id(local_id), _party_count(peers.size()) {
    std::vector<MpCommPeer> addresses;
    addresses.reserve(peers.size());
    for (const auto& [id, address] : peers) {
        addresses.push_back({id, address.c_str()});
    }
    check_error(MpCommOpenEndpoint(local_id, addresses.data(), addresses.size(), &_handle));
}

Endpoint::~Endpoint() {
    MpCommCloseEndpoint(_handle);
}

Task Endpoint::create_task(TaskId id) const {
    return Task(_handle, id, _party_count, _party_id);
}

Task::Task(std::uintptr_t endpoint, TaskId id, std::size_t party_count, PartyId party_id)
    : _party_id(party_id), _party_count(party_count) {
    check_error(MpCommOpenTask(endpoint, id, &_handle));
}

Task::~Task() {
    if (_handle != 0) {
        MpCommCloseTask(_handle);
    }
}

Task::Task(Task&& other) noexcept
    : _handle(other._handle), _party_id(other._party_id), _party_count(other._party_count),
      _next_round(std::move(other._next_round)) {
    other._handle = 0;
    other._party_id = 0;
    other._party_count = 0;
}

Task& Task::operator=(Task&& other) noexcept {
    if (this != &other) {
        if (_handle != 0) {
            MpCommCloseTask(_handle);
        }
        _handle = other._handle;
        _party_id = other._party_id;
        _party_count = other._party_count;
        _next_round = std::move(other._next_round);
        other._handle = 0;
        other._party_id = 0;
        other._party_count = 0;
    }
    return *this;
}

std::uint64_t Task::next_round(ThreadId thread_id) const {
    std::lock_guard<std::mutex> lock(_rounds_mutex);
    const auto it = _next_round.find(thread_id);
    return it == _next_round.end() ? 0 : it->second.business;
}

std::uint64_t Task::prepare_round(ThreadId thread_id) const {
    if ((static_cast<std::uint64_t>(thread_id) & sync_channel_bit) != 0) {
        throw std::invalid_argument("communication channel ID is reserved for round synchronization");
    }
    std::lock_guard<std::mutex> lock(_rounds_mutex);
    return _next_round[thread_id].business;
}

void Task::advance_round(ThreadId thread_id) const {
    std::lock_guard<std::mutex> lock(_rounds_mutex);
    ++_next_round.at(thread_id).business;
}

void Task::sync_round(ThreadId thread_id, std::uint64_t local_next_round, std::chrono::milliseconds timeout) const {
    std::uint64_t control_round;
    {
        std::lock_guard<std::mutex> lock(_rounds_mutex);
        control_round = _next_round.at(thread_id).control;
    }
    const auto control_channel = static_cast<std::uint64_t>(thread_id) | sync_channel_bit;
    std::array<std::uint8_t, 8> payload{};
    auto round = local_next_round;
    for (auto it = payload.rbegin(); it != payload.rend(); ++it) {
        *it = static_cast<std::uint8_t>(round);
        round >>= 8;
    }

    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    check_error(MpCommBroadcastAndReceive(_handle, control_round, control_channel, payload.data(), payload.size(),
                                          timeout.count(), &reply));
    auto synchronized_round = local_next_round;
    for (std::size_t i = 0; i < reply.size; ++i) {
        const auto& message = reply.data[i];
        if (message.size != payload.size()) {
            throw std::runtime_error("invalid round synchronization payload size");
        }
        std::uint64_t remote_round = 0;
        for (std::size_t j = 0; j < message.size; ++j) {
            remote_round = (remote_round << 8) | message.data[j];
        }
        synchronized_round = std::max(synchronized_round, remote_round);
    }

    std::lock_guard<std::mutex> lock(_rounds_mutex);
    auto& rounds = _next_round.at(thread_id);
    rounds.business = synchronized_round;
    ++rounds.control;
}

void Task::send(PartyId recipient, const Bytes& payload, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    send(std::vector<PartyId>{recipient}, payload, thread_id, timeout);
}

void Task::send(const std::vector<PartyId>& recipients,
                const Bytes& payload,
                ThreadId thread_id,
                std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    const auto round = prepare_round(thread_id);
    check_error(MpCommSend(_handle, round, static_cast<std::uint64_t>(thread_id),
                           const_cast<PartyId*>(recipients.data()), recipients.size(),
                           const_cast<std::uint8_t*>(payload.data()), payload.size(), timeout.count()));
    sync_round(thread_id, round + 1, timeout);
}

void Task::broadcast(const Bytes& payload, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    const auto round = prepare_round(thread_id);
    check_error(MpCommBroadcast(_handle, round, static_cast<std::uint64_t>(thread_id),
                                const_cast<std::uint8_t*>(payload.data()), payload.size(), timeout.count()));
    sync_round(thread_id, round + 1, timeout);
}

Messages Task::receive(PartyId sender, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    return receive(std::vector<PartyId>{sender}, thread_id, timeout);
}

Messages
Task::receive(const std::vector<PartyId>& senders, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    const auto round = prepare_round(thread_id);
    if (senders.empty()) {
        sync_round(thread_id, round, timeout);
        return {};
    }
    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    check_error(MpCommReceive(_handle, round, static_cast<std::uint64_t>(thread_id),
                              const_cast<PartyId*>(senders.data()), senders.size(), timeout.count(), &reply));
    auto messages = unpack_messages(reply);
    sync_round(thread_id, round + 1, timeout);
    return messages;
}

Messages Task::receive(ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    const auto round = prepare_round(thread_id);
    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    check_error(MpCommReceiveFromAll(_handle, round, static_cast<std::uint64_t>(thread_id), timeout.count(), &reply));
    auto messages = unpack_messages(reply);
    sync_round(thread_id, round + 1, timeout);
    return messages;
}

Messages
Task::broadcast_and_receive(const Bytes& payload, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    const auto round = prepare_round(thread_id);
    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    // CGo exposes a mutable pointer, but the ABI only reads the input to copy it.
    check_error(MpCommBroadcastAndReceive(_handle, round, static_cast<std::uint64_t>(thread_id),
                                          const_cast<std::uint8_t*>(payload.data()), payload.size(), timeout.count(),
                                          &reply));
    auto messages = unpack_messages(reply);
    advance_round(thread_id);
    return messages;
}

}  // namespace mpcomm
