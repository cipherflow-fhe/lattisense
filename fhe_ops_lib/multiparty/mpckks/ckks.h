/*
 * Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstddef>
#include <cstdint>

#include "mpcomm/mpcomm.h"
#include "multiparty/common.h"
#include "schemes/ckks/ckks.h"

namespace fhe_ops_lib {

class CkksRefreshProtocol : public Handle {
public:
    static int get_minimum_level_for_refresh(const CkksParameter& param, double scale, std::size_t party_count);
    CkksRefreshProtocol(const CkksParameter& param, double noise_sigma);
    Handle sample_crp(uint8_t (&seed)[32]) const;
    RefreshShare
    gen_share(const SecretKey& secret_key, const CkksCiphertext& ct, const Handle& crp, std::size_t party_count) const;
    void aggregate_shares(const RefreshShare& share1, const RefreshShare& share2, RefreshShare& share_out) const;
    void
    finalize(const CkksCiphertext& ct, const Handle& crp, const RefreshShare& aggregate, CkksCiphertext& out) const;

private:
    CkksParameter _parameter;
};

// The borrowed task and its endpoint must outlive the context. Do not move the task while it is borrowed.
// All parties run collectives in the same order per channel. Do not reuse a channel after a communication failure.
class MultipartyCkksContext : public CkksContext {
public:
    // Generates a local secret key share and collectively generates the public and relinearization keys on channel 0.
    static MultipartyCkksContext
    create_random_context(const CkksParameter& param, mpcomm::Task& task, double noise_flooding_sigma);
    static MultipartyCkksContext
    create_empty_context(const CkksParameter& param, mpcomm::Task& task, double noise_flooding_sigma);

    // All parties request the same rotations on channel 0. Keys are uncompressed at maximum level.
    void gen_rotation_keys();
    void gen_rotation_keys(const std::vector<int32_t>& rotations, bool include_swap_rows = false);

    const SecretKey& local_secret_key_share() const {
        return _local_share;
    }
    double noise_flooding_sigma() const {
        return _noise_flooding_sigma;
    }
    mpcomm::PartyId party_id() const {
        return _task.party_id();
    }
    mpcomm::Task& task() const {
        return _task;
    }
    std::size_t party_count() const {
        return _task.party_count();
    }

    // Collective decryption always uses channel 0.
    CkksPlaintext decrypt(const CkksCiphertext& ct);
    // All parties contribute; only the recipient gets a plaintext.
    CkksPlaintext decrypt(const CkksCiphertext& ct, mpcomm::PartyId recipient);

    // All participants must authorize the same ciphertext and recipient key.
    CkksCiphertext key_switch(const CkksCiphertext& ct, const PublicKey& recipient_key);
    // Only output_party finalizes. It is a joint-key member, not the external owner of recipient_key.
    CkksCiphertext key_switch(const CkksCiphertext& ct, const PublicKey& recipient_key, mpcomm::PartyId output_party);

    // All parties get the refreshed ciphertext. Discard the context after a refresh failure.
    CkksCiphertext refresh(const CkksCiphertext& ct);
    // Only output_party receives the result. Other parties return an empty ciphertext.
    CkksCiphertext refresh(const CkksCiphertext& ct, mpcomm::PartyId output_party);
    // The runner supplies the local share and the channel assigned by the compiled graph.
    CkksCiphertext refresh(const CkksCiphertext& ct,
                           const SecretKey& share,
                           mpcomm::PartyId output_party,
                           mpcomm::ChannelId channel_id);

private:
    MultipartyCkksContext(mpcomm::Task& task, double noise_flooding_sigma)
        : _task(task), _noise_flooding_sigma(noise_flooding_sigma) {}

    SecretKey _local_share;
    mpcomm::Task& _task;
    double _noise_flooding_sigma;
};

}  // namespace fhe_ops_lib
