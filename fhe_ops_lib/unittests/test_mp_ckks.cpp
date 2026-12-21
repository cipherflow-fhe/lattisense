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
#include "multiparty/mpckks/ckks.h"
#include "test_utils.h"

using namespace fhe_ops_lib;

namespace {

CkksCiphertext
shared_input(MultipartyCkksContext& context, mpcomm::PartyId input_party_id, int level, std::vector<double>& expected) {
    if (context.party_id() == input_party_id) {
        auto input = new_real_ct(context, level, true, 6);
        expected = std::move(input.message);
        context.task().broadcast(input.ciphertext.serialize());
        return std::move(input.ciphertext);
    }
    return CkksCiphertext::deserialize(context.task().receive(input_party_id));
}

}  // namespace

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS encrypt-decrypt", "[multiparty]") {
    constexpr mpcomm::PartyId recipient = 1;
    run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
        std::vector<double> expected;
        const auto input = shared_input(context, recipient, param.max_level(), expected);
        const auto output = context.decrypt(input, recipient);
        if (id == recipient) {
            verify_ckks_precision(context, expected, output);
        }
    });
}

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS collective relinearization", "[multiparty]") {
    constexpr mpcomm::PartyId recipient = 0;
    run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
        std::vector<double> expected;
        const auto input = shared_input(context, recipient, param.max_level(), expected);
        const auto product = context.mult(input, input);
        const auto relinearized = context.relinearize(product);
        const auto output = context.decrypt(context.rescale(relinearized), recipient);
        if (id == recipient) {
            for (auto& value : expected) {
                value *= value;
            }
            verify_ckks_precision(context, expected, output);
        }
    });
}

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS collective rotation", "[multiparty]") {
    constexpr int32_t step = 3;
    constexpr mpcomm::PartyId recipient = 0;
    run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
        context.gen_rotation_keys({step});
        std::vector<double> input_values;
        const auto input = shared_input(context, recipient, param.max_level(), input_values);
        const auto output = context.decrypt(context.rotate(input, step), recipient);
        if (id == recipient) {
            verify_ckks_precision(context, vec_rotate(input_values, step), output);
        }
    });
}

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS collective key switch and decrypt", "[multiparty]") {
    constexpr mpcomm::PartyId output_party = 0;
    constexpr mpcomm::PartyId external_recipient = 3;
    const mpcomm::Peers delivery_peers{{output_party, "127.0.0.1:23156"}, {external_recipient, "127.0.0.1:23157"}};

    auto group = std::async(std::launch::async, [&] {
        const mpcomm::Endpoint endpoint(output_party, delivery_peers);
        auto delivery = endpoint.create_task(1);
        const auto recipient_key = PublicKey::deserialize(delivery.receive(external_recipient));
        std::vector<double> expected;
        run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
            const auto input = shared_input(context, output_party, param.max_level() - 1, expected);
            const auto switched = context.key_switch(input, recipient_key, output_party);
            if (id == output_party) {
                delivery.send(external_recipient, switched.serialize());
            }
        });
        return expected;
    });

    const mpcomm::Endpoint endpoint(external_recipient, delivery_peers);
    auto delivery = endpoint.create_task(1);
    auto recipient_context = CkksContext::create_random_context(param);
    delivery.send(output_party, recipient_context.public_key().serialize());
    const auto switched = CkksCiphertext::deserialize(delivery.receive(output_party));
    const auto expected = group.get();
    verify_ckks_precision(recipient_context, expected, recipient_context.decrypt(switched));
}

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS refresh", "[multiparty]") {
    constexpr mpcomm::PartyId recipient = 0;
    const int min_level =
        CkksRefreshProtocol::get_minimum_level_for_refresh(param, param.default_scale(), peers.size());
    run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
        std::vector<double> expected;
        const auto input = shared_input(context, recipient, min_level, expected);
        const auto refreshed = context.refresh(input);
        const auto output = context.decrypt(refreshed, recipient);
        if (id == recipient) {
            verify_ckks_precision(context, expected, output);
        }
    });
}
