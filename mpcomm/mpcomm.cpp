#include "mpcomm/mpcomm.h"

#include <memory>
#include <stdexcept>

#include "libmpcomm_go.h"

namespace mpcomm {
namespace {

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
    : _handle(other._handle), _party_id(other._party_id), _party_count(other._party_count) {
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
        other._handle = 0;
        other._party_id = 0;
        other._party_count = 0;
    }
    return *this;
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
    check_error(MpCommSend(_handle, static_cast<std::uint64_t>(thread_id), const_cast<PartyId*>(recipients.data()),
                           recipients.size(), const_cast<std::uint8_t*>(payload.data()), payload.size(),
                           timeout.count()));
}

void Task::broadcast(const Bytes& payload, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    check_error(MpCommBroadcast(_handle, static_cast<std::uint64_t>(thread_id),
                                const_cast<std::uint8_t*>(payload.data()), payload.size(), timeout.count()));
}

Messages Task::receive(PartyId sender, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    return receive(std::vector<PartyId>{sender}, thread_id, timeout);
}

Messages
Task::receive(const std::vector<PartyId>& senders, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    check_error(MpCommReceive(_handle, static_cast<std::uint64_t>(thread_id), const_cast<PartyId*>(senders.data()),
                              senders.size(), timeout.count(), &reply));
    return unpack_messages(reply);
}

Messages Task::receive(ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    check_error(MpCommReceiveFromAll(_handle, static_cast<std::uint64_t>(thread_id), timeout.count(), &reply));
    return unpack_messages(reply);
}

Messages
Task::broadcast_and_receive(const Bytes& payload, ThreadId thread_id, std::chrono::milliseconds timeout) const {
    if (_handle == 0) {
        throw std::runtime_error("communication task has been moved from");
    }
    MpCommMessages reply{};
    const std::unique_ptr<MpCommMessages, decltype(&MpCommFreeMessages)> owned(&reply, MpCommFreeMessages);
    // CGo exposes a mutable pointer, but the ABI only reads the input to copy it.
    check_error(MpCommBroadcastAndReceive(_handle, static_cast<std::uint64_t>(thread_id),
                                          const_cast<std::uint8_t*>(payload.data()), payload.size(), timeout.count(),
                                          &reply));
    return unpack_messages(reply);
}

}  // namespace mpcomm
