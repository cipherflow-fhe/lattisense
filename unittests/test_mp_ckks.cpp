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

#include <any>
#include <memory>
#include <unordered_map>
#include <utility>
#include <vector>

#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "fixture.hpp"
#include "cxx_fhe_task.h"
#include "utils.h"

using namespace fhe_ops_lib;

namespace {

template <typename RunFunc>
void run_ckks_backends(MultipartyCkksFixture& fixture, const std::string& name, RunFunc run) {
    const auto path = "/mp_" + CkksTestDefaultParams::get_tag() + "/" + name;
    SECTION("cpu") {
        fixture.run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
            FheTaskCpu project(cpu_base_path + path);
            run(id, context, project);
        });
    }
#ifdef LATTISENSE_ENABLE_GPU
    SECTION("gpu") {
        fixture.run_ckks_parties([&](std::size_t id, MultipartyCkksContext& context) {
            FheTaskGpu project(gpu_base_path + path);
            run(id, context, project);
        });
    }
#endif
}

}  // namespace

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS collective refresh parties", "[multiparty][ckks][refresh]") {
    run_ckks_backends(*this, "CKKS_collective_refresh/level_4",
                      [&](std::size_t id, MultipartyCkksContext& context, auto& project) {
                          auto [expected, x] = shared_input(context, 5);
                          CkksCiphertext output(param, param.max_level() - 1);
                          project.run(&context, {{"in_x", &x}, {"out_z", &output}});
                          const auto plaintext = decrypt_output(context, output);
                          if (id == recipient) {
                              REQUIRE(project.algo() == Algo::ALGO_CKKS);
                              REQUIRE(project.param_json().at("enable_bootstrapping") == false);
                              REQUIRE(output.level() == param.max_level() - 1);
                              REQUIRE_FALSE(plaintext.is_empty());
                              verify_ckks_precision(context, expected, plaintext);
                          }
                      });
}

TEST_CASE_METHOD(MultipartyCkksFixture,
                 "CKKS collective refresh and relinearization",
                 "[multiparty][ckks][refresh][relin]") {
    run_ckks_backends(*this, "CKKS_collective_refresh_relin",
                      [&](std::size_t id, MultipartyCkksContext& context, auto& project) {
                          auto [a, x] = shared_input(context, param.max_level());
                          auto [b, y] = shared_input(context, param.max_level());
                          CkksCiphertext output(param, param.max_level() - 1);
                          project.run(&context, {{"in_x", &x}, {"in_y", &y}, {"out_z", &output}});
                          const auto plaintext = decrypt_output(context, output);
                          if (id == recipient) {
                              const auto expected = vec_mul(vec_mul(a, b), vec_sub(vec_mul(a, a), vec_mul(b, b)));
                              REQUIRE(output.level() == param.max_level() - 1);
                              verify_ckks_precision(context, expected, plaintext);
                          }
                      });
}

TEST_CASE_METHOD(MultipartyCkksFixture,
                 "CKKS collective refresh with relin, rotations and custom weights",
                 "[multiparty][ckks][refresh][relin][rotate][cmp][custom]") {
    const auto encode_weights = [](ExecutionContext& ctx, std::unordered_map<NodeId, std::any>& data,
                                   const ComputeNode& node) {
        auto* context = ctx.get_arithmetic_context<CkksContext>();
        const auto input = std::any_cast<std::shared_ptr<CustomData>>(data.at(node.input_nodes.front()->id));
        const auto* output = node.output_nodes.front();
        auto encoded = std::make_shared<CkksPlaintext>(context->parameter(), output->metadata());
        context->encode(*input->get_typed_data<std::vector<double>>(), *encoded);
        data[output->id] = std::move(encoded);
    };

    auto weights = rand_real_values(param.max_slots());
    run_ckks_backends(*this, "CKKS_collective_refresh_relin_rotate_cmp_custom",
                      [&](std::size_t id, MultipartyCkksContext& context, auto& project) {
                          context.gen_rotation_keys({1, -1});
                          project.bind_custom_executors({{"encode_weights", encode_weights}});
                          auto [a, x] = shared_input(context, param.max_level());
                          auto [b, y] = shared_input(context, param.max_level());
                          CustomData weight_input(static_cast<void*>(&weights));
                          CkksCiphertext output(param, param.max_level() - 1);
                          project.run(&context,
                                      {{"in_x", &x}, {"in_y", &y}, {"in_weights", &weight_input}, {"out_z", &output}});
                          const auto plaintext = decrypt_output(context, output);
                          if (id == recipient) {
                              const auto xy = vec_mul(a, b);
                              const auto neighbors = vec_add(vec_rotate(xy, 1), vec_rotate(xy, -1));
                              verify_ckks_precision(context, vec_mul(neighbors, vec_mul(a, weights)), plaintext);
                          }
                      });
}

TEST_CASE_METHOD(MultipartyCkksFixture, "CKKS collective key switch", "[multiparty][ckks][key_switch]") {
    auto target = CkksContext::create_random_context(param);
    const auto public_key = target.public_key().serialize();
    const int level = param.max_level() - 1;
    std::vector<double> expected;
    std::vector<CkksCiphertext> outputs(peers.size());
    outputs[evaluator] = CkksCiphertext(param, level);
    run_ckks_backends(*this, "CKKS_collective_key_switch",
                      [&](std::size_t id, MultipartyCkksContext& context, auto& project) {
                          auto [message, x] = shared_input(context, level);
                          if (id == recipient) {
                              expected = std::move(message);
                          }
                          auto pk = PublicKey::deserialize(public_key);
                          project.run(&context, {{"in_x", &x}, {"in_pk", &pk}, {"out_z", &outputs[id]}});
                      });
    for (std::size_t id = 0; id < outputs.size(); ++id) {
        REQUIRE(outputs[id].is_empty() == (id != evaluator));
    }
    REQUIRE(outputs[evaluator].level() == level);
    REQUIRE(outputs[evaluator].scale() == param.default_scale());
    REQUIRE(outputs[evaluator].metadata().log_slots == param.log_max_slots());
    verify_ckks_precision(target, expected, target.decrypt(outputs[evaluator]));
}

TEST_CASE_METHOD(MultipartyCkksFixture,
                 "CKKS refresh and key switch to two recipients",
                 "[multiparty][ckks][refresh][key_switch]") {
    auto target_a = CkksContext::create_random_context(param);
    auto target_b = CkksContext::create_random_context(param);
    const auto key_a = target_a.public_key().serialize();
    const auto key_b = target_b.public_key().serialize();
    std::vector<double> expected;
    std::vector<CkksCiphertext> a(peers.size()), b(peers.size());
    a[evaluator] = CkksCiphertext(param, param.max_level());
    b[evaluator] = CkksCiphertext(param, param.max_level() - 1);
    run_ckks_backends(
        *this, "CKKS_refresh_and_key_switch", [&](std::size_t id, MultipartyCkksContext& context, auto& project) {
            auto [message, x] = shared_input(context, param.max_level());
            if (id == recipient) {
                expected = vec_mul(message, message);
            }
            auto pk_a = PublicKey::deserialize(key_a);
            auto pk_b = PublicKey::deserialize(key_b);
            project.run(&context,
                        {{"in_x", &x}, {"in_pk_a", &pk_a}, {"in_pk_b", &pk_b}, {"out_a", &a[id]}, {"out_b", &b[id]}});
        });
    REQUIRE(a[evaluator].level() == param.max_level());
    REQUIRE(b[evaluator].level() == param.max_level() - 1);
    verify_ckks_precision(target_a, expected, target_a.decrypt(a[evaluator]));
    verify_ckks_precision(target_b, expected, target_b.decrypt(b[evaluator]));
}
