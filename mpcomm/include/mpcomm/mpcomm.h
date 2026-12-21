#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace mpcomm {

inline constexpr std::chrono::milliseconds TIMEOUT{30000};

using PartyId = std::uint64_t;
using TaskId = std::uint64_t;
// Parties agree on logical channel IDs in [0, 2^63).
enum class ThreadId : std::uint64_t {};
using Bytes = std::vector<std::uint8_t>;
using Peers = std::map<PartyId, std::string>;
using Messages = std::map<PartyId, Bytes>;

class Task {
public:
    ~Task();
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;
    Task(Task&& other) noexcept;
    Task& operator=(Task&& other) noexcept;

    std::size_t party_count() const {
        return _party_count;
    }

    // A task may communicate concurrently only on distinct logical channels. Calls on one
    // channel must remain ordered. Moving or destroying the task requires no active calls.
    // Messages are ordered independently for each (channel, sender, receiver).
    // Only the named peers participate; other parties need not call anything or be online.
    // Send waits for matching receives. After a communication failure discard the channel.
    // Explicitly empty recipient or sender lists are no-ops.
    void send(PartyId recipient,
              const Bytes& payload,
              ThreadId thread_id = ThreadId{},
              std::chrono::milliseconds timeout = TIMEOUT) const;
    void send(const std::vector<PartyId>& recipients,
              const Bytes& payload,
              ThreadId thread_id = ThreadId{},
              std::chrono::milliseconds timeout = TIMEOUT) const;
    void
    broadcast(const Bytes& payload, ThreadId thread_id = ThreadId{}, std::chrono::milliseconds timeout = TIMEOUT) const;
    Messages
    receive(PartyId sender, ThreadId thread_id = ThreadId{}, std::chrono::milliseconds timeout = TIMEOUT) const;
    Messages receive(const std::vector<PartyId>& senders,
                     ThreadId thread_id = ThreadId{},
                     std::chrono::milliseconds timeout = TIMEOUT) const;
    Messages receive(ThreadId thread_id = ThreadId{}, std::chrono::milliseconds timeout = TIMEOUT) const;

    // Broadcasts the payload and returns one message from every remote party.
    Messages broadcast_and_receive(const Bytes& payload,
                                   ThreadId thread_id = ThreadId{},
                                   std::chrono::milliseconds timeout = TIMEOUT) const;

    // Existing timeout-only calls use channel 0.
    void send(PartyId recipient, const Bytes& payload, std::chrono::milliseconds timeout) const {
        send(recipient, payload, ThreadId{}, timeout);
    }
    void send(const std::vector<PartyId>& recipients, const Bytes& payload, std::chrono::milliseconds timeout) const {
        send(recipients, payload, ThreadId{}, timeout);
    }
    void broadcast(const Bytes& payload, std::chrono::milliseconds timeout) const {
        broadcast(payload, ThreadId{}, timeout);
    }
    Messages receive(PartyId sender, std::chrono::milliseconds timeout) const {
        return receive(sender, ThreadId{}, timeout);
    }
    Messages receive(const std::vector<PartyId>& senders, std::chrono::milliseconds timeout) const {
        return receive(senders, ThreadId{}, timeout);
    }
    Messages receive(std::chrono::milliseconds timeout) const {
        return receive(ThreadId{}, timeout);
    }
    Messages broadcast_and_receive(const Bytes& payload, std::chrono::milliseconds timeout) const {
        return broadcast_and_receive(payload, ThreadId{}, timeout);
    }

    PartyId party_id() const {
        return _party_id;
    }

private:
    friend class Endpoint;
    Task(std::uintptr_t endpoint, TaskId id, std::size_t party_count, PartyId party_id);

    std::uintptr_t _handle = 0;
    PartyId _party_id = 0;
    std::size_t _party_count;
};

// Owns a listening endpoint. All participants must provide the same peer map,
// including their own address. RPC is for trusted peers only; IDs are not authenticated.
class Endpoint {
public:
    Endpoint(PartyId local_id, const Peers& peers);
    ~Endpoint();
    Endpoint(const Endpoint&) = delete;
    Endpoint& operator=(const Endpoint&) = delete;

    // All peers use the same ID. Do not reuse task IDs on an endpoint. Closing the
    // endpoint cancels communication operations; a Task can be destroyed after its endpoint closes.
    Task create_task(TaskId id) const;

private:
    std::uintptr_t _handle = 0;
    PartyId _party_id;
    std::size_t _party_count;
};

}  // namespace mpcomm
