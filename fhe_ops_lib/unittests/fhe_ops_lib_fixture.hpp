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
#include "multiparty/mpbfv/bfv.h"
#include "multiparty/mpckks/ckks.h"
#include "schemes/bfv/bfv.h"
#include "schemes/ckks/ckks.h"
#include "test_utils.h"

using namespace fhe_ops_lib;
using namespace std;

struct BfvTestParams {
    static BfvParameter create() {
        constexpr int logN = 13;
        constexpr uint64_t t = 65537;
        return BfvParameter::create_parameter(logN, t);
    }
};

struct CkksTestParams {
    static constexpr bool compressed_keys = false;
    static CkksParameter create() {
        constexpr int logN = 14;
        return CkksParameter::create_parameter(logN);
    }
};

struct CkksCITestParams {
    static constexpr bool compressed_keys = false;
    static CkksParameter create() {
        // The moduli are generated with LogNthRoot = max(LogN+2, 17), so every prime
        // is 1 mod 4N and the parameter set works for the conjugate-invariant ring.
        constexpr int logN = 15;
        return CkksParameter::create_parameter(logN, RingType::ConjugateInvariant);
    }
};

// Bootstrapping parameter sets are only used by the bootstrapping tests: creating
// a bootstrapped context generates the whole bootstrapping key bundle.
struct CkksBtpTestParams {
    static constexpr bool compressed_keys = false;
    static CkksParameter create() {
        constexpr int logN = 14;
        return CkksParameter::create_parameter(logN, RingType::Standard, /*enable_bootstrapping=*/true);
    }
};

struct CkksBtpCompressedTestParams : CkksBtpTestParams {
    static constexpr bool compressed_keys = true;
};

struct CkksCIBtpTestParams {
    static constexpr bool compressed_keys = false;
    static CkksParameter create() {
        constexpr int logN = 15;
        return CkksParameter::create_parameter(logN, RingType::ConjugateInvariant, /*enable_bootstrapping=*/true);
    }
};

template <typename P> class BfvFixture {
protected:
    BfvParameter param;
    BfvContext ctx;
    int level;

public:
    BfvFixture() : param(P::create()), ctx(BfvContext::create_random_context(param)), level(param.max_level()) {}
};

template <typename P> class CkksFixture {
protected:
    CkksParameter param;
    CkksContext ctx;
    int level;
    double scale;

public:
    CkksFixture()
        : param(P::create()),
          ctx(CkksContext::create_random_context(param, EncryptorType::PUBLIC_KEY, P::compressed_keys)),
          level(param.max_level()), scale(param.default_scale()) {}
};

struct MultipartyBfvFixture {
protected:
    inline static const mpcomm::Peers peers{{0, "127.0.0.1:23147"}, {1, "127.0.0.1:23148"}, {2, "127.0.0.1:23149"}};
    static constexpr double noise_sigma = 3.2;
    BfvParameter param;

    template <typename Func> void run_bfv_parties(Func run) const {
        run_parties(peers.size(), [&](std::size_t id) {
            const mpcomm::Endpoint endpoint(id, peers);
            auto task = endpoint.create_task(1);
            auto context = MultipartyBfvContext::create_random_context(param, task, noise_sigma);
            run(id, context);
        });
    }

public:
    MultipartyBfvFixture() : param(BfvTestParams::create()) {}
};

struct MultipartyCkksFixture {
protected:
    inline static const mpcomm::Peers peers{{0, "127.0.0.1:23150"}, {1, "127.0.0.1:23151"}, {2, "127.0.0.1:23152"}};
    static constexpr double noise_sigma = 3.2;
    CkksParameter param;

    template <typename Func> void run_ckks_parties(Func run) const {
        run_parties(peers.size(), [&](std::size_t id) {
            const mpcomm::Endpoint endpoint(id, peers);
            auto task = endpoint.create_task(1);
            auto context = MultipartyCkksContext::create_random_context(param, task, noise_sigma);
            run(id, context);
        });
    }

public:
    MultipartyCkksFixture()
        : param(CkksParameter::create_parameter(14, GENERATE(RingType::Standard, RingType::ConjugateInvariant))) {}
};
