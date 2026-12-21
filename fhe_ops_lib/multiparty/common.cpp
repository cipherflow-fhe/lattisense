/*
 * Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "multiparty/common.h"

#include <cerrno>
#include <stdexcept>
#include <system_error>
#include <utility>

#ifdef _WIN32
#    include <windows.h>
#    include <bcrypt.h>
#else
#    include <unistd.h>
#endif

#include "schemes/base/internal.h"

namespace fhe_ops_lib {

void random_seed(uint8_t (&seed)[32]) {
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, seed, sizeof(seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        throw std::runtime_error("BCryptGenRandom failed for multiparty seed");
    }
#else
    if (getentropy(seed, sizeof(seed)) != 0) {
        throw std::system_error(errno, std::generic_category(), "getentropy failed for multiparty seed");
    }
#endif
}

void jointly_sample_seed(const mpcomm::Task& task,
                         uint8_t (&seed)[32],
                         mpcomm::ChannelId channel_id,
                         std::chrono::milliseconds timeout) {
    random_seed(seed);
    const auto messages = task.broadcast_and_receive(Bytes(seed, seed + sizeof(seed)), channel_id, timeout);
    for (const auto& message : messages) {
        const auto& remote_seed = message.second;
        if (remote_seed.size() != sizeof(seed)) {
            throw std::invalid_argument("multiparty seed contribution must contain exactly 32 bytes");
        }
        unsigned int carry = 0;
        for (std::size_t i = sizeof(seed); i-- > 0;) {
            const auto sum = static_cast<unsigned int>(seed[i]) + remote_seed[i] + carry;
            seed[i] = static_cast<uint8_t>(sum);
            carry = sum >> 8;
        }
    }
}

Bytes RefreshShare::serialize() const {
    return export_raw_data<uint8_t>([this](uint8_t** data, uint64_t* size) {
        uint64_t handle = 0;
        CHECK(SerializeRefreshShare(get(), data, size, &handle));
        return handle;
    });
}

RefreshShare RefreshShare::deserialize(BytesView data) {
    uint64_t handle = 0;
    CHECK(DeserializeRefreshShare(const_cast<uint8_t*>(data.data()), data.size(), &handle));
    return RefreshShare(std::move(handle));
}

}  // namespace fhe_ops_lib
