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

#include "multiparty/collective_keygen.h"

#include <array>
#include <stdexcept>
#include <utility>

#include "mpcomm/mpcomm.h"
#include "multiparty/common.h"
#include "schemes/base/internal.h"

namespace fhe_ops_lib {

Bytes PublicKeyGenShare::serialize() const {
    return export_raw_data<uint8_t>([this](uint8_t** data, uint64_t* size) {
        uint64_t handle = 0;
        CHECK(SerializePublicKeyGenShare(get(), data, size, &handle));
        return handle;
    });
}

PublicKeyGenShare PublicKeyGenShare::deserialize(BytesView data) {
    uint64_t handle = 0;
    CHECK(DeserializePublicKeyGenShare(const_cast<uint8_t*>(data.data()), data.size(), &handle));
    return PublicKeyGenShare(std::move(handle));
}

PublicKeyProtocol::PublicKeyProtocol(const Parameter& params) : _parameter(params) {
    CHECK(CreatePublicKeyProtocol(_parameter.get(), &_value));
}

Handle PublicKeyProtocol::sample_crp(gsl::span<const uint8_t, 32> seed) const {
    uint64_t handle = 0;
    CHECK(SamplePublicKeyGenCRP(get(), const_cast<uint8_t*>(seed.data()), &handle));
    return own_handle(handle);
}

PublicKeyGenShare PublicKeyProtocol::allocate_share() const {
    uint64_t handle = 0;
    CHECK(AllocatePublicKeyGenShare(get(), &handle));
    return PublicKeyGenShare(std::move(handle));
}

void PublicKeyProtocol::gen_share(const SecretKey& secret_key, const Handle& crp, PublicKeyGenShare& share_out) const {
    CHECK(GenPublicKeyGenShare(get(), secret_key.get(), crp.get(), share_out.get()));
}

void PublicKeyProtocol::aggregate_shares(const PublicKeyGenShare& share1,
                                         const PublicKeyGenShare& share2,
                                         PublicKeyGenShare& share_out) const {
    CHECK(AggregatePublicKeyGenShares(get(), share1.get(), share2.get(), share_out.get()));
}

PublicKey PublicKeyProtocol::finalize(const PublicKeyGenShare& aggregate, const Handle& crp) const {
    uint64_t handle = 0;
    CHECK(GenCollectivePublicKey(get(), _parameter.get(), aggregate.get(), crp.get(), &handle));
    return PublicKey(std::move(handle));
}

PublicKey::PublicKey(const Parameter& params, const SecretKey& local_secret_key_share, const mpcomm::Task& task) {
    if (params.is_empty()) {
        throw std::runtime_error("parameter is not set");
    }
    if (local_secret_key_share.is_empty()) {
        throw std::runtime_error("local secret key share is not set");
    }

    uint8_t seed[32];
    jointly_sample_seed(task, seed);
    const PublicKeyProtocol protocol(params);
    const auto crp = protocol.sample_crp(seed);
    auto aggregate = protocol.allocate_share();
    protocol.gen_share(local_secret_key_share, crp, aggregate);
    for (const auto& message : task.broadcast_and_receive(aggregate.serialize())) {
        const auto share = PublicKeyGenShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    *this = protocol.finalize(aggregate, crp);
}

Bytes RelinKeyGenShare::serialize() const {
    return export_raw_data<uint8_t>([this](uint8_t** data, uint64_t* size) {
        uint64_t handle = 0;
        CHECK(SerializeRelinKeyGenShare(get(), data, size, &handle));
        return handle;
    });
}

RelinKeyGenShare RelinKeyGenShare::deserialize(BytesView data) {
    uint64_t handle = 0;
    CHECK(DeserializeRelinKeyGenShare(const_cast<uint8_t*>(data.data()), data.size(), &handle));
    return RelinKeyGenShare(std::move(handle));
}

RelinKeyProtocol::RelinKeyProtocol(const Parameter& params) : _parameter(params) {
    CHECK(CreateRelinKeyProtocol(_parameter.get(), &_value));
}

Handle RelinKeyProtocol::sample_crp(gsl::span<const uint8_t, 32> seed) const {
    uint64_t handle = 0;
    CHECK(SampleRelinKeyGenCRP(get(), const_cast<uint8_t*>(seed.data()), &handle));
    return own_handle(handle);
}

RelinKeyProtocol::Shares RelinKeyProtocol::allocate_shares() const {
    uint64_t ephemeral = 0;
    uint64_t round_one = 0;
    uint64_t round_two = 0;
    CHECK(AllocateRelinKeyGenShares(get(), &ephemeral, &round_one, &round_two));
    return {own_handle(ephemeral), RelinKeyGenShare(std::move(round_one)), RelinKeyGenShare(std::move(round_two))};
}

void RelinKeyProtocol::gen_share_round_one(const SecretKey& secret_key,
                                           const Handle& crp,
                                           const Handle& ephemeral_key,
                                           RelinKeyGenShare& share_out) const {
    CHECK(GenRelinKeyGenShareRoundOne(get(), secret_key.get(), crp.get(), ephemeral_key.get(), share_out.get()));
}

void RelinKeyProtocol::gen_share_round_two(const SecretKey& secret_key,
                                           const Handle& ephemeral_key,
                                           const RelinKeyGenShare& round_one,
                                           RelinKeyGenShare& share_out) const {
    CHECK(GenRelinKeyGenShareRoundTwo(get(), secret_key.get(), ephemeral_key.get(), round_one.get(), share_out.get()));
}

void RelinKeyProtocol::aggregate_shares(const RelinKeyGenShare& share1,
                                        const RelinKeyGenShare& share2,
                                        RelinKeyGenShare& share_out) const {
    CHECK(AggregateRelinKeyGenShares(get(), share1.get(), share2.get(), share_out.get()));
}

RelinKey RelinKeyProtocol::finalize(const RelinKeyGenShare& round_one, const RelinKeyGenShare& round_two) const {
    uint64_t handle = 0;
    CHECK(GenCollectiveRelinKey(get(), _parameter.get(), round_one.get(), round_two.get(), &handle));
    return RelinKey(std::move(handle));
}

RelinKey::RelinKey(const Parameter& params, const SecretKey& local_secret_key_share, const mpcomm::Task& task) {
    if (params.is_empty()) {
        throw std::runtime_error("parameter is not set");
    }
    if (local_secret_key_share.is_empty()) {
        throw std::runtime_error("local secret key share is not set");
    }

    uint8_t seed[32];
    jointly_sample_seed(task, seed);
    const RelinKeyProtocol protocol(params);
    const auto crp = protocol.sample_crp(seed);
    auto [ephemeral_key, round_one, round_two] = protocol.allocate_shares();
    protocol.gen_share_round_one(local_secret_key_share, crp, ephemeral_key, round_one);
    for (const auto& message : task.broadcast_and_receive(round_one.serialize())) {
        const auto share = RelinKeyGenShare::deserialize(message.second);
        protocol.aggregate_shares(round_one, share, round_one);
    }
    protocol.gen_share_round_two(local_secret_key_share, ephemeral_key, round_one, round_two);
    for (const auto& message : task.broadcast_and_receive(round_two.serialize())) {
        const auto share = RelinKeyGenShare::deserialize(message.second);
        protocol.aggregate_shares(round_two, share, round_two);
    }
    *this = protocol.finalize(round_one, round_two);
}

Bytes GaloisKeyGenShare::serialize() const {
    return export_raw_data<uint8_t>([this](uint8_t** data, uint64_t* size) {
        uint64_t handle = 0;
        CHECK(SerializeGaloisKeyGenShare(get(), data, size, &handle));
        return handle;
    });
}

GaloisKeyGenShare GaloisKeyGenShare::deserialize(BytesView data) {
    uint64_t handle = 0;
    CHECK(DeserializeGaloisKeyGenShare(const_cast<uint8_t*>(data.data()), data.size(), &handle));
    return GaloisKeyGenShare(std::move(handle));
}

GaloisKeyProtocol::GaloisKeyProtocol(const Parameter& params) : _parameter(params) {
    CHECK(CreateGaloisKeyProtocol(_parameter.get(), &_value));
}

Handle GaloisKeyProtocol::sample_crp(gsl::span<const uint8_t, 32> seed) const {
    uint64_t handle = 0;
    CHECK(SampleGaloisKeyGenCRP(get(), const_cast<uint8_t*>(seed.data()), &handle));
    return own_handle(handle);
}

GaloisKeyGenShare GaloisKeyProtocol::allocate_share() const {
    uint64_t handle = 0;
    CHECK(AllocateGaloisKeyGenShare(get(), &handle));
    return GaloisKeyGenShare(std::move(handle));
}

void GaloisKeyProtocol::gen_share(const SecretKey& secret_key,
                                  uint64_t galois_element,
                                  const Handle& crp,
                                  GaloisKeyGenShare& share_out) const {
    CHECK(GenGaloisKeyGenShare(get(), secret_key.get(), galois_element, crp.get(), share_out.get()));
}

void GaloisKeyProtocol::aggregate_shares(const GaloisKeyGenShare& share1,
                                         const GaloisKeyGenShare& share2,
                                         GaloisKeyGenShare& share_out) const {
    CHECK(AggregateGaloisKeyGenShares(get(), share1.get(), share2.get(), share_out.get()));
}

GaloisKey GaloisKeyProtocol::finalize(const GaloisKeyGenShare& aggregate, const Handle& crp) const {
    uint64_t handle = 0;
    CHECK(GenCollectiveGaloisKey(get(), _parameter.get(), aggregate.get(), crp.get(), &handle));
    return GaloisKey(std::move(handle));
}

GaloisKey::GaloisKey(const Parameter& params,
                     const SecretKey& local_secret_key_share,
                     uint64_t galois_element,
                     const mpcomm::Task& task) {
    if (params.is_empty()) {
        throw std::runtime_error("parameter is not set");
    }
    if (local_secret_key_share.is_empty()) {
        throw std::runtime_error("local secret key share is not set");
    }

    uint8_t seed[32];
    jointly_sample_seed(task, seed);
    const GaloisKeyProtocol protocol(params);
    const auto crp = protocol.sample_crp(seed);
    auto aggregate = protocol.allocate_share();
    protocol.gen_share(local_secret_key_share, galois_element, crp, aggregate);
    for (const auto& message : task.broadcast_and_receive(aggregate.serialize())) {
        const auto share = GaloisKeyGenShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    *this = protocol.finalize(aggregate, crp);
}

Bytes KeySwitchShare::serialize() const {
    return export_raw_data<uint8_t>([this](uint8_t** data, uint64_t* size) {
        uint64_t handle = 0;
        CHECK(SerializeKeySwitchShare(get(), data, size, &handle));
        return handle;
    });
}

KeySwitchShare KeySwitchShare::deserialize(BytesView data) {
    uint64_t handle = 0;
    CHECK(DeserializeKeySwitchShare(const_cast<uint8_t*>(data.data()), data.size(), &handle));
    return KeySwitchShare(std::move(handle));
}

KeySwitchProtocol::KeySwitchProtocol(const Parameter& params, double noise_flooding_sigma)
    : _parameter(params), _noise_flooding_sigma(noise_flooding_sigma) {
    CHECK(CreateKeySwitchProtocol(require_handle(_parameter, "key switch requires parameters"), _noise_flooding_sigma,
                                  &_value));
}

KeySwitchShare KeySwitchProtocol::allocate_share(const Ciphertext& ciphertext) const {
    uint64_t handle = 0;
    CHECK(AllocateKeySwitchShare(get(), ciphertext.level(), &handle));
    return KeySwitchShare(std::move(handle));
}

void KeySwitchProtocol::gen_share(const Ciphertext& ciphertext,
                                  const SecretKey& source_share,
                                  const SecretKey& target_share,
                                  KeySwitchShare& share_out) const {
    CHECK(GenKeySwitchShare(get(), source_share.get(), target_share.get(), ciphertext.get(), share_out.get()));
}

void KeySwitchProtocol::aggregate_shares(const KeySwitchShare& share1,
                                         const KeySwitchShare& share2,
                                         KeySwitchShare& share_out) const {
    CHECK(AggregateKeySwitchShares(get(), share1.get(), share2.get(), share_out.get()));
}

void KeySwitchProtocol::finalize(const Ciphertext& ciphertext,
                                 const KeySwitchShare& aggregate,
                                 Ciphertext& ciphertext_out) const {
    CHECK(FinalizeKeySwitch(get(), ciphertext.get(), aggregate.get(), ciphertext_out.get()));
    ciphertext_out.sync_metadata();
}

Bytes PublicKeySwitchShare::serialize() const {
    return export_raw_data<uint8_t>([this](uint8_t** data, uint64_t* size) {
        uint64_t handle = 0;
        CHECK(SerializePublicKeySwitchShare(get(), data, size, &handle));
        return handle;
    });
}

PublicKeySwitchShare PublicKeySwitchShare::deserialize(BytesView data) {
    uint64_t handle = 0;
    CHECK(DeserializePublicKeySwitchShare(const_cast<uint8_t*>(data.data()), data.size(), &handle));
    return PublicKeySwitchShare(std::move(handle));
}

PublicKeySwitchProtocol::PublicKeySwitchProtocol(const Parameter& params, double noise_flooding_sigma)
    : _parameter(params), _noise_flooding_sigma(noise_flooding_sigma) {
    CHECK(CreatePublicKeySwitchProtocol(require_handle(_parameter, "recipient switch requires parameters"),
                                        _noise_flooding_sigma, &_value));
}

PublicKeySwitchShare PublicKeySwitchProtocol::allocate_share(const Ciphertext& ciphertext) const {
    uint64_t handle = 0;
    CHECK(AllocatePublicKeySwitchShare(get(), ciphertext.level(), &handle));
    return PublicKeySwitchShare(std::move(handle));
}

void PublicKeySwitchProtocol::gen_share(const Ciphertext& ciphertext,
                                        const SecretKey& secret_key,
                                        const PublicKey& recipient_key,
                                        PublicKeySwitchShare& share_out) const {
    CHECK(GenPublicKeySwitchShare(get(), secret_key.get(),
                                  require_handle(recipient_key, "recipient switch requires a public key"),
                                  ciphertext.get(), share_out.get()));
}

void PublicKeySwitchProtocol::aggregate_shares(const PublicKeySwitchShare& share1,
                                               const PublicKeySwitchShare& share2,
                                               PublicKeySwitchShare& share_out) const {
    CHECK(AggregatePublicKeySwitchShares(get(), share1.get(), share2.get(), share_out.get()));
}

void PublicKeySwitchProtocol::finalize(const Ciphertext& ciphertext,
                                       const PublicKeySwitchShare& aggregate,
                                       Ciphertext& ciphertext_out) const {
    CHECK(FinalizePublicKeySwitch(get(), ciphertext.get(), aggregate.get(), ciphertext_out.get()));
    ciphertext_out.sync_metadata();
}

}  // namespace fhe_ops_lib
