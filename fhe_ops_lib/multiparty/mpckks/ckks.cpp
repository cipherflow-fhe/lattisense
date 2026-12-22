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

#include "multiparty/mpckks/ckks.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <stdexcept>
#include <utility>

#include "multiparty/collective_keygen.h"
#include "multiparty/common.h"
#include "schemes/base/internal.h"

namespace fhe_ops_lib {

int CkksRefreshProtocol::get_minimum_level_for_refresh(const CkksParameter& param,
                                                       double scale,
                                                       std::size_t party_count) {
    int level = 0;
    GoUint log_bound = 0;
    CHECK(GetCkksMinimumLevelForRefresh(param.get(), scale, party_count, &level, &log_bound));
    return level;
}

CkksRefreshProtocol::CkksRefreshProtocol(const CkksParameter& param, double noise_sigma) : _parameter(param.copy()) {
    CHECK(CreateCkksRefreshProtocol(_parameter.get(), noise_sigma, &_value));
}

Handle CkksRefreshProtocol::sample_crp(uint8_t (&seed)[32]) const {
    uint64_t handle = 0;
    // Each refresh samples a fresh seed, so the CRP sequence can stay at zero.
    CHECK(SampleCkksRefreshCRP(get(), _parameter.get(), seed, 0, &handle));
    return own_handle(handle);
}

RefreshShare CkksRefreshProtocol::gen_share(const SecretKey& secret_key,
                                            const CkksCiphertext& ct,
                                            const Handle& crp,
                                            std::size_t party_count) const {
    int input_level = 0;
    GoUint log_bound = 0;
    CHECK(GetCkksMinimumLevelForRefresh(_parameter.get(), ct.metadata().scale, party_count, &input_level, &log_bound));
    uint64_t handle = 0;
    CHECK(AllocateCkksRefreshShare(get(), input_level, _parameter.max_level(), &handle));
    RefreshShare share(std::move(handle));
    CHECK(GenCkksRefreshShare(get(), secret_key.get(), ct.get(), crp.get(), share.get(), log_bound));
    return share;
}

void CkksRefreshProtocol::aggregate_shares(const RefreshShare& share1,
                                           const RefreshShare& share2,
                                           RefreshShare& share_out) const {
    CHECK(AggregateCkksRefreshShares(get(), share1.get(), share2.get(), share_out.get()));
}

void CkksRefreshProtocol::finalize(const CkksCiphertext& ct,
                                   const Handle& crp,
                                   const RefreshShare& aggregate,
                                   CkksCiphertext& out) const {
    uint64_t handle = 0;
    CHECK(FinalizeCkksRefresh(get(), _parameter.get(), ct.get(), crp.get(), aggregate.get(), &handle));
    out = CkksCiphertext(std::move(handle));
}

MultipartyCkksContext MultipartyCkksContext::create_random_context(const CkksParameter& param,
                                                                   mpcomm::Task& task,
                                                                   double noise_flooding_sigma) {
    if (task.party_count() < 2) {
        throw std::invalid_argument("multiparty context requires at least two parties");
    }
    if (!std::isfinite(noise_flooding_sigma * noise_flooding_sigma) || noise_flooding_sigma <= 0) {
        throw std::invalid_argument("multiparty noise flooding sigma must be finite and positive");
    }
    if (param.is_empty()) {
        throw std::runtime_error("CKKS parameter is not set");
    }

    MultipartyCkksContext context(task, noise_flooding_sigma);
    context._parameter = param.copy();
    context._encoder = CkksEncoder(context._parameter);
    context._key_generator = KeyGenerator(context._parameter);
    context._local_share = SecretKey(context._key_generator);

    context._public_key = PublicKey(context._parameter, context._local_share, task);
    context._encryptor = Encryptor(context._parameter, context._public_key);
    context._evaluation_key_set = EvaluationKeySet(RelinKey(context._parameter, context._local_share, task), {});
    context._evaluator = CkksEvaluator(context._parameter, context._evaluation_key_set);
    return context;
}

MultipartyCkksContext MultipartyCkksContext::create_empty_context(const CkksParameter& param,
                                                                  mpcomm::Task& task,
                                                                  double noise_flooding_sigma) {
    if (task.party_count() < 2) {
        throw std::invalid_argument("multiparty context requires at least two parties");
    }
    if (!std::isfinite(noise_flooding_sigma * noise_flooding_sigma) || noise_flooding_sigma <= 0) {
        throw std::invalid_argument("multiparty noise flooding sigma must be finite and positive");
    }
    if (param.is_empty()) {
        throw std::runtime_error("CKKS parameter is not set");
    }

    MultipartyCkksContext context(task, noise_flooding_sigma);
    context._parameter = param.copy();
    context._encoder = CkksEncoder(context._parameter);
    context._key_generator = KeyGenerator(context._parameter);
    context._evaluation_key_set = EvaluationKeySet(RelinKey(), {});
    context._evaluator = CkksEvaluator(context._parameter, context._evaluation_key_set);
    return context;
}

void MultipartyCkksContext::gen_rotation_keys() {
    const int log_slots = _parameter.log_max_slots();
    std::vector<int32_t> rotations;
    rotations.reserve(2 * log_slots - 1);
    for (int i = 0; i < log_slots; ++i) {
        rotations.push_back(1 << i);
    }
    for (int i = 0; i < log_slots - 1; ++i) {
        rotations.push_back(-(1 << i));
    }
    gen_rotation_keys(rotations, !_parameter.is_conjugate_invariant());
    _enable_naf_decomposed_rotation_keys = true;
}

void MultipartyCkksContext::gen_rotation_keys(const std::vector<int32_t>& rotations, bool include_swap_rows) {
    std::vector<uint64_t> elements(rotations.size() + (include_swap_rows ? 1 : 0));
    CHECK(GetGaloisElementsForRotations(_parameter.get(), const_cast<int32_t*>(rotations.data()), rotations.size(),
                                        include_swap_rows, elements.data()));
    std::sort(elements.begin(), elements.end());
    elements.erase(std::unique(elements.begin(), elements.end()), elements.end());
    for (const auto element : elements) {
        _evaluation_key_set.set_galois_key(GaloisKey(_parameter, _local_share, element, _task));
    }
    _evaluator = CkksEvaluator(_parameter, _evaluation_key_set);
    _enable_naf_decomposed_rotation_keys = false;
}

CkksPlaintext MultipartyCkksContext::decrypt(const CkksCiphertext& ct) {
    const KeySwitchProtocol protocol(_parameter, _noise_flooding_sigma);
    uint64_t zero_key_handle = 0;
    CHECK(CreateZeroSecretKey(_parameter.get(), &zero_key_handle));
    const SecretKey zero_key(std::move(zero_key_handle));
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, zero_key, aggregate);
    const auto messages = _task.broadcast_and_receive(aggregate.serialize());
    for (const auto& message : messages) {
        const auto share = KeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    CkksCiphertext switched(_parameter, ct.level());
    protocol.finalize(ct, aggregate, switched);
    const Decryptor zero_decryptor(_parameter, zero_key);
    uint64_t plaintext_handle = 0;
    CHECK(CkksDecrypt(zero_decryptor.get(), switched.get(), &plaintext_handle));
    return CkksPlaintext(std::move(plaintext_handle));
}

CkksPlaintext MultipartyCkksContext::decrypt(const CkksCiphertext& ct, mpcomm::PartyId recipient) {
    const KeySwitchProtocol protocol(_parameter, _noise_flooding_sigma);
    uint64_t zero_key_handle = 0;
    CHECK(CreateZeroSecretKey(_parameter.get(), &zero_key_handle));
    const SecretKey zero_key(std::move(zero_key_handle));
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, zero_key, aggregate);
    if (_task.party_id() != recipient) {
        _task.send(recipient, aggregate.serialize());
        return {};
    }

    const auto messages = _task.receive_all();
    for (const auto& message : messages) {
        const auto share = KeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    CkksCiphertext switched(_parameter, ct.level());
    protocol.finalize(ct, aggregate, switched);
    const Decryptor zero_decryptor(_parameter, zero_key);
    uint64_t plaintext_handle = 0;
    CHECK(CkksDecrypt(zero_decryptor.get(), switched.get(), &plaintext_handle));
    return CkksPlaintext(std::move(plaintext_handle));
}

CkksCiphertext MultipartyCkksContext::key_switch(const CkksCiphertext& ct, const PublicKey& recipient_key) {
    const PublicKeySwitchProtocol protocol(_parameter, _noise_flooding_sigma);
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, recipient_key, aggregate);
    const auto messages = _task.broadcast_and_receive(aggregate.serialize());
    for (const auto& message : messages) {
        const auto share = PublicKeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    CkksCiphertext ciphertext(_parameter, ct.level());
    protocol.finalize(ct, aggregate, ciphertext);
    return ciphertext;
}

CkksCiphertext MultipartyCkksContext::key_switch(const CkksCiphertext& ct,
                                                 const PublicKey& recipient_key,
                                                 mpcomm::PartyId output_party,
                                                 mpcomm::ChannelId channel_id) {
    const PublicKeySwitchProtocol protocol(_parameter, _noise_flooding_sigma);
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, recipient_key, aggregate);
    if (_task.party_id() != output_party) {
        _task.send(output_party, aggregate.serialize(), channel_id);
        return {};
    }

    const auto messages = _task.receive_all(channel_id);
    for (const auto& message : messages) {
        const auto share = PublicKeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    CkksCiphertext ciphertext(_parameter, ct.level());
    protocol.finalize(ct, aggregate, ciphertext);
    return ciphertext;
}

CkksCiphertext MultipartyCkksContext::refresh(const CkksCiphertext& ct) {
    const CkksRefreshProtocol protocol(_parameter, _noise_flooding_sigma);
    uint8_t seed[32];
    jointly_sample_seed(_task, seed);
    const auto crp = protocol.sample_crp(seed);
    auto aggregate = protocol.gen_share(_local_share, ct, crp, party_count());
    const auto messages = _task.broadcast_and_receive(aggregate.serialize());
    for (const auto& message : messages) {
        const auto share = RefreshShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    CkksCiphertext out;
    protocol.finalize(ct, crp, aggregate, out);
    return out;
}

CkksCiphertext
MultipartyCkksContext::refresh(const CkksCiphertext& ct, mpcomm::PartyId output_party, mpcomm::ChannelId channel_id) {
    const CkksRefreshProtocol protocol(_parameter, _noise_flooding_sigma);
    uint8_t seed[32];
    jointly_sample_seed(_task, seed, channel_id);
    const auto crp = protocol.sample_crp(seed);
    auto aggregate = protocol.gen_share(_local_share, ct, crp, party_count());
    if (_task.party_id() != output_party) {
        _task.send(output_party, aggregate.serialize(), channel_id);
        return {};
    }

    const auto messages = _task.receive_all(channel_id);
    for (const auto& message : messages) {
        const auto share = RefreshShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    CkksCiphertext out;
    protocol.finalize(ct, crp, aggregate, out);
    return out;
}

void CkksContextInternal::set_local_secret_key_share(CkksContext& ctx, const SecretKey& share) {
    // The caller owns the share for the duration of run().
    dynamic_cast<MultipartyCkksContext&>(ctx)._local_share = keep_handle<SecretKey>(share.get());
}

}  // namespace fhe_ops_lib
