/*
 * Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <chrono>
#include <cstdint>

#include "mpcomm/mpcomm.h"
#include "schemes/base/types.h"

namespace fhe_ops_lib {

class RefreshShare : public Handle {
public:
    using Handle::Handle;
    Bytes serialize() const;
    static RefreshShare deserialize(BytesView data);
};

using mpcomm::TIMEOUT;  // Keep existing callers working without defining a second timeout.

void random_seed(uint8_t (&seed)[32]);
void jointly_sample_seed(const mpcomm::Task& task,
                         uint8_t (&seed)[32],
                         mpcomm::ChannelId channel_id = 0,
                         std::chrono::milliseconds timeout = mpcomm::TIMEOUT);
}  // namespace fhe_ops_lib
