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

#include <iostream>
#include <unordered_map>
#include <vector>
#include <chrono>

#include "cxx_fhe_task.h"
#include "cxx_abi_bridge_executors.h"
#include "multiparty/mpbfv/bfv.h"
#include "multiparty/mpckks/ckks.h"

extern "C" {
#include "../mega_ag_runners/wrapper.h"
}

namespace lattisense {

FheTaskCpu::FheTaskCpu(const std::string& project_path) : FheTask{project_path} {
    task_handle = create_fhe_cpu_task(project_path.c_str());

    bind_abi_executors();
}

void FheTaskCpu::bind_abi_executors() {
    ExecutorFunc abi_export = create_abi_export_executor(_algo, false);
    ExecutorFunc abi_import = create_abi_import_executor(_algo, false);
    bind_cpu_task_abi_bridge_executors(task_handle, reinterpret_cast<void*>(&abi_export),
                                       reinterpret_cast<void*>(&abi_import));
}

FheTaskCpu::~FheTaskCpu() {
    release_fhe_cpu_task(task_handle);
}

void FheTaskCpu::bind_custom_executors(const std::unordered_map<std::string, ExecutorFunc>& custom_executors) {
    std::vector<const char*> custom_types;
    std::vector<void*> executor_ptrs;

    for (const auto& [custom_type, executor] : custom_executors) {
        custom_types.push_back(custom_type.c_str());
        executor_ptrs.push_back(reinterpret_cast<void*>(const_cast<ExecutorFunc*>(&executor)));
    }

    bind_cpu_task_custom_executors(task_handle, custom_types.data(), executor_ptrs.data(), custom_types.size());
}

void FheTaskCpu::request_cancel() noexcept {
    cancel_fhe_cpu_task(task_handle);
}

uint64_t
FheTaskCpu::run(FheContext* context, const std::vector<CxxVectorArgument>& cxx_args, ProgressCallback progress_cb) {
    auto start = std::chrono::high_resolution_clock::now();

    int n_in_args = 0, n_out_args = 0;
    n_in_args = check_signatures(context, cxx_args, _task_signature, _algo);
    n_out_args = cxx_args.size() - n_in_args;

    check_parameter(context, _param_json);

    nlohmann::json key_signature = _task_signature["key"];

    mpcomm_task_handle comm_task = nullptr;
    if (key_signature.value("sk_share", -1) >= 0) {
        if (const auto* bfv = dynamic_cast<const MultipartyBfvContext*>(context)) {
            comm_task = &bfv->task();
        } else if (const auto* ckks = dynamic_cast<const MultipartyCkksContext*>(context)) {
            comm_task = &ckks->task();
        }
    }

    auto runtime_cxx_args = build_runtime_cxx_arguments(cxx_args, n_in_args, key_signature, context);
    int runtime_n_in_args = runtime_cxx_args.size() - n_out_args;

    new_args(runtime_n_in_args, n_out_args);

    export_cxx_arguments(runtime_cxx_args, input_args, output_args);

    // Wrap std::function into C callback
    progress_callback_t c_cb = nullptr;
    void* c_ud = nullptr;
    if (progress_cb) {
        c_cb = [](int completed, int total, void* ud) {
            auto* fn = static_cast<ProgressCallback*>(ud);
            (*fn)(completed, total);
        };
        c_ud = &progress_cb;
    }

    int ret = run_fhe_cpu_task(task_handle, input_args.data(), input_args.size(), output_args.data(),
                               output_args.size(), comm_task, c_cb, c_ud);

    if (ret == FHE_TASK_CANCELLED) {
        throw TaskCancelledException();
    }
    if (ret != FHE_TASK_OK) {
        throw std::runtime_error("Failed to run CPU project");
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start);
#ifdef LATTISENSE_DEV
    std::cout << "Run CPU time: " << duration.count() / 1.0e6 << " ms" << std::endl;
#endif

    return duration.count();
}

}  // namespace lattisense
