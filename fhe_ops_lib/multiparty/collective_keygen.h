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

#include <array>
#include <cstdint>
#include <utility>

#include "schemes/base/types.h"

namespace fhe_ops_lib {

class PublicKeyGenShare : public Handle {
public:
    explicit PublicKeyGenShare(uint64_t&& handle) : Handle(std::move(handle)) {}
    Bytes serialize() const;
    static PublicKeyGenShare deserialize(BytesView data);
};

// Use the same fresh public seed for all instances in a CKG round and aggregate each share once.
class PublicKeyProtocol : public Handle {
public:
    // The parameter is borrowed and must outlive the protocol without being moved.
    explicit PublicKeyProtocol(const Parameter& params);
    PublicKeyProtocol(const Parameter&&) = delete;

    Handle sample_crp(gsl::span<const uint8_t, 32> seed) const;
    PublicKeyGenShare allocate_share() const;
    void gen_share(const SecretKey& secret_key, const Handle& crp, PublicKeyGenShare& share_out) const;
    void aggregate_shares(const PublicKeyGenShare& share1,
                          const PublicKeyGenShare& share2,
                          PublicKeyGenShare& share_out) const;
    PublicKey finalize(const PublicKeyGenShare& aggregate, const Handle& crp) const;

private:
    const Parameter& _parameter;
};

class RelinKeyGenShare : public Handle {
public:
    using Handle::Handle;
    Bytes serialize() const;
    static RelinKeyGenShare deserialize(BytesView data);
};

class RelinKeyProtocol : public Handle {
public:
    struct Shares {
        Handle ephemeral_key;
        RelinKeyGenShare round_one;
        RelinKeyGenShare round_two;
    };

    // The parameter is borrowed and must outlive the protocol without being moved.
    explicit RelinKeyProtocol(const Parameter& params);
    RelinKeyProtocol(const Parameter&&) = delete;

    Handle sample_crp(gsl::span<const uint8_t, 32> seed) const;
    Shares allocate_shares() const;
    void gen_share_round_one(const SecretKey& secret_key,
                             const Handle& crp,
                             const Handle& ephemeral_key,
                             RelinKeyGenShare& share_out) const;
    void gen_share_round_two(const SecretKey& secret_key,
                             const Handle& ephemeral_key,
                             const RelinKeyGenShare& round_one,
                             RelinKeyGenShare& share_out) const;
    void
    aggregate_shares(const RelinKeyGenShare& share1, const RelinKeyGenShare& share2, RelinKeyGenShare& share_out) const;
    RelinKey finalize(const RelinKeyGenShare& round_one, const RelinKeyGenShare& round_two) const;

private:
    const Parameter& _parameter;
};

class GaloisKeyGenShare : public Handle {
public:
    using Handle::Handle;
    Bytes serialize() const;
    static GaloisKeyGenShare deserialize(BytesView data);
};

class GaloisKeyProtocol : public Handle {
public:
    // The parameter is borrowed and must outlive the protocol without being moved.
    explicit GaloisKeyProtocol(const Parameter& params);
    GaloisKeyProtocol(const Parameter&&) = delete;

    Handle sample_crp(gsl::span<const uint8_t, 32> seed) const;
    GaloisKeyGenShare allocate_share() const;
    void gen_share(const SecretKey& secret_key,
                   uint64_t galois_element,
                   const Handle& crp,
                   GaloisKeyGenShare& share_out) const;
    void aggregate_shares(const GaloisKeyGenShare& share1,
                          const GaloisKeyGenShare& share2,
                          GaloisKeyGenShare& share_out) const;
    GaloisKey finalize(const GaloisKeyGenShare& aggregate, const Handle& crp) const;

private:
    const Parameter& _parameter;
};

class KeySwitchShare : public Handle {
public:
    using Handle::Handle;
    Bytes serialize() const;
    static KeySwitchShare deserialize(BytesView data);
};

class KeySwitchProtocol : public Handle {
public:
    // The parameter is borrowed and must outlive the protocol without being moved.
    KeySwitchProtocol(const Parameter& params, double noise_flooding_sigma);
    KeySwitchProtocol(const Parameter&&, double) = delete;

    KeySwitchShare allocate_share(const Ciphertext& ciphertext) const;
    void gen_share(const Ciphertext& ciphertext,
                   const SecretKey& source_share,
                   const SecretKey& target_share,
                   KeySwitchShare& share_out) const;
    void aggregate_shares(const KeySwitchShare& share1, const KeySwitchShare& share2, KeySwitchShare& share_out) const;
    void finalize(const Ciphertext& ciphertext, const KeySwitchShare& aggregate, Ciphertext& ciphertext_out) const;

private:
    const Parameter& _parameter;
    double _noise_flooding_sigma;
};

class PublicKeySwitchShare : public Handle {
public:
    using Handle::Handle;
    Bytes serialize() const;
    static PublicKeySwitchShare deserialize(BytesView data);
};

class PublicKeySwitchProtocol : public Handle {
public:
    // The parameter is borrowed and must outlive the protocol without being moved.
    PublicKeySwitchProtocol(const Parameter& params, double noise_flooding_sigma);
    PublicKeySwitchProtocol(const Parameter&&, double) = delete;

    PublicKeySwitchShare allocate_share(const Ciphertext& ciphertext) const;
    void gen_share(const Ciphertext& ciphertext,
                   const SecretKey& secret_key,
                   const PublicKey& recipient_key,
                   PublicKeySwitchShare& share_out) const;
    void aggregate_shares(const PublicKeySwitchShare& share1,
                          const PublicKeySwitchShare& share2,
                          PublicKeySwitchShare& share_out) const;
    void
    finalize(const Ciphertext& ciphertext, const PublicKeySwitchShare& aggregate, Ciphertext& ciphertext_out) const;

private:
    const Parameter& _parameter;
    double _noise_flooding_sigma;
};

}  // namespace fhe_ops_lib
