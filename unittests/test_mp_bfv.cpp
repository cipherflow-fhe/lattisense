/*
 * Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <cstdint>
#include <vector>

#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "fixture.hpp"
#include "cxx_fhe_task.h"
#include "utils.h"

using namespace fhe_ops_lib;

namespace {

template <typename RunFunc> void run_bfv_backends(MultipartyBfvFixture& fixture, const std::string& name, RunFunc run) {
    const auto path = "/mp_" + BfvTestDefaultParams::get_tag() + "/" + name;
    SECTION("cpu") {
        fixture.run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
            FheTaskCpu project(cpu_base_path + path);
            run(id, context, project);
        });
    }
#ifdef LATTISENSE_ENABLE_GPU
    SECTION("gpu") {
        fixture.run_bfv_parties([&](std::size_t id, MultipartyBfvContext& context) {
            FheTaskGpu project(gpu_base_path + path);
            run(id, context, project);
        });
    }
#endif
}

}  // namespace

TEST_CASE_METHOD(MultipartyBfvFixture, "BFV collective refresh", "[.multiparty][bfv][refresh]") {
    run_bfv_backends(*this, "BFV_collective_refresh",
                     [&](std::size_t id, MultipartyBfvContext& context, auto& project) {
                         auto [expected, x] = shared_input(context, 0);
                         BfvCiphertext output(param, param.max_level());
                         project.run(&context, {{"in_x", &x}, {"out_z", &output}});
                         const auto plaintext = decrypt_output(context, output);
                         if (id == recipient) {
                             std::vector<uint64_t> decoded;
                             context.decode(plaintext, decoded);
                             REQUIRE(decoded == expected);
                         }
                     });
}

TEST_CASE_METHOD(MultipartyBfvFixture,
                 "BFV collective refresh and relinearization",
                 "[.multiparty][bfv][refresh][relin]") {
    run_bfv_backends(*this, "BFV_collective_refresh_relin",
                     [&](std::size_t id, MultipartyBfvContext& context, auto& project) {
                         auto [expected, x] = shared_input(context, param.max_level());
                         BfvCiphertext output(param, param.max_level());
                         project.run(&context, {{"in_x", &x}, {"out_z", &output}});
                         const auto plaintext = decrypt_output(context, output);
                         if (id == recipient) {
                             std::vector<uint64_t> decoded;
                             context.decode(plaintext, decoded);
                             REQUIRE(decoded == vec_mod_mul(expected, expected, param.t()));
                         }
                     });
}
