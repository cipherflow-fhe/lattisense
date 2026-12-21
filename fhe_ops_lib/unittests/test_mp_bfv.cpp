/*
 * Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <cstdint>
#include <future>
#include <utility>
#include <vector>

#define CATCH_CONFIG_MAIN
#include "catch.hpp"

#include "fhe_ops_lib_fixture.hpp"
#include "mpcomm/mpcomm.h"
#include "multiparty/mpbfv/bfv.h"
#include "test_utils.h"

using namespace fhe_ops_lib;

namespace {

BfvCiphertext shared_input(MultipartyBfvContext& context,
                           mpcomm::PartyId input_party_id,
                           int level,
                           std::vector<uint64_t>& expected) {
    if (context.party_id() == input_party_id) {
        auto input = new_ct(context, level);
        expected = std::move(input.message);
        context.task().broadcast(input.ciphertext.serialize());
        return std::move(input.ciphertext);
    }
    return BfvCiphertext::deserialize(context.task().receive(input_party_id));
}

}  // namespace

TEST_CASE_METHOD(MultipartyBfvFixture, "BFV encrypt-decrypt", "[multiparty]") {
    constexpr mpcomm::PartyId recipient = 1;
    run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
        std::vector<uint64_t> expected;
        const auto input = shared_input(context, recipient, param.max_level(), expected);
        const auto output = context.decrypt(input, recipient);
        if (id == recipient) {
            std::vector<uint64_t> decoded;
            context.decode(output, decoded);
            REQUIRE(decoded == expected);
        }
    });
}

TEST_CASE_METHOD(MultipartyBfvFixture, "BFV collective relinearization", "[multiparty]") {
    constexpr mpcomm::PartyId recipient = 0;
    run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
        std::vector<uint64_t> expected;
        const auto input = shared_input(context, recipient, param.max_level(), expected);
        const auto product = context.mult(input, input);
        const auto relinearized = context.relinearize(product);
        const auto output = context.decrypt(relinearized, recipient);
        if (id == recipient) {
            std::vector<uint64_t> decoded;
            context.decode(output, decoded);
            for (auto& value : expected) {
                value = (value * value) % param.t();
            }
            REQUIRE(decoded == expected);
        }
    });
}

TEST_CASE_METHOD(MultipartyBfvFixture, "BFV collective rotation", "[multiparty]") {
    constexpr int32_t step = 3;
    constexpr mpcomm::PartyId recipient = 0;
    run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
        context.gen_rotation_keys({step});
        std::vector<uint64_t> input_values;
        const auto input = shared_input(context, recipient, param.max_level(), input_values);
        const auto output = context.decrypt(context.rotate_cols(input, step), recipient);
        if (id == recipient) {
            std::vector<uint64_t> decoded;
            context.decode(output, decoded);
            REQUIRE(decoded == vec_rotate_col(input_values, step));
        }
    });
}

TEST_CASE_METHOD(MultipartyBfvFixture, "BFV collective key switch and decrypt", "[multiparty]") {
    constexpr mpcomm::PartyId output_party = 0;
    constexpr mpcomm::PartyId external_recipient = 3;
    const mpcomm::Peers delivery_peers{{output_party, "127.0.0.1:23153"}, {external_recipient, "127.0.0.1:23154"}};

    auto group = std::async(std::launch::async, [&] {
        const mpcomm::Endpoint endpoint(output_party, delivery_peers);
        auto delivery = endpoint.create_task(1);
        const auto recipient_key = PublicKey::deserialize(delivery.receive(external_recipient));
        std::vector<uint64_t> expected;
        run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
            const auto input = shared_input(context, output_party, param.max_level(), expected);
            const auto switched = context.key_switch(input, recipient_key, output_party);
            if (id == output_party) {
                delivery.send(external_recipient, switched.serialize());
            }
        });
        return expected;
    });

    const mpcomm::Endpoint endpoint(external_recipient, delivery_peers);
    auto delivery = endpoint.create_task(1);
    auto recipient_context = BfvContext::create_random_context(param);
    delivery.send(output_party, recipient_context.public_key().serialize());
    const auto switched = BfvCiphertext::deserialize(delivery.receive(output_party));
    const auto expected = group.get();
    std::vector<uint64_t> decoded;
    recipient_context.decode(recipient_context.decrypt(switched), decoded);
    REQUIRE(decoded == expected);
}

TEST_CASE_METHOD(MultipartyBfvFixture, "BFV refresh", "[multiparty]") {
    constexpr mpcomm::PartyId recipient = 0;
    run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
        std::vector<uint64_t> expected;
        const auto input = shared_input(context, recipient, 0, expected);
        const auto refreshed = context.refresh(input);
        const auto output = context.decrypt(refreshed, recipient);
        if (id == recipient) {
            std::vector<uint64_t> decoded;
            context.decode(output, decoded);
            REQUIRE(decoded == expected);
        }
    });
}
