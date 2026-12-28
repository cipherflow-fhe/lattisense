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

/** @file cpu_wrapper.cpp
 * @brief CPU wrapper implementation for MegaAG execution
 */

#include "../mega_ag.h"
#include "../cpu_task_utils.h"
#include "../../fhe_ops_lib/schemes/bfv/bfv.h"
#include "../../fhe_ops_lib/schemes/ckks/ckks.h"
#include "../../lib/thread_pool/BS_thread_pool.hpp"
#include "../../lib/gsl/span"

#ifdef LATTISENSE_DEV
#    include "../cpu_mem_monitor.h"
#endif

extern "C" {
#include "../wrapper.h"
}

#include <chrono>
#include <iostream>
#include <any>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

namespace cpu_wrapper {

using namespace fhe_ops_lib;

template <HEScheme SchemeType, typename TContext>
void _run_mega_ag_impl(gsl::span<CArgument> input_args,
                       gsl::span<CArgument> output_args,
                       const MegaAG& mega_ag,
                       ProgressCallback progress_cb = nullptr,
                       const std::atomic<bool>* cancel_flag = nullptr) {
    std::unique_ptr<TContext> context;
    init_context<SchemeType, TContext>(mega_ag.parameter, context);

    auto start = std::chrono::high_resolution_clock::now();

    const auto num_threads = cpu_worker_count();
    std::cout << "[CPU] Workers: " << num_threads << std::endl;
    BS::priority_thread_pool pool(num_threads);

    // Extract input handles and build available_data map
    std::vector<void*> input_handles = extract_input_handles(input_args);
    std::unordered_map<NodeId, std::any> available_data = init_available_data(mega_ag, input_handles);

    // Build output handle map for IMPORT_FROM_ABI get_other_args
    std::unordered_map<NodeId, void*> output_handle_map = extract_output_handle_map(mega_ag, output_args);

    // Provide all output dest pointers to IMPORT_FROM_ABI nodes via get_other_args.
    auto get_other_args = [&output_handle_map](const CompoundComputeNode& node) -> std::vector<std::any> {
        if (compute_contains_operation(node, OperationType::IMPORT_FROM_ABI)) {
            return {&output_handle_map};
        }
        return {};
    };

    RunTasksOptions options;
    options.get_other_args = get_other_args;
    options.progress_callback = progress_cb;
    options.cancel_flag = cancel_flag;

#ifdef LATTISENSE_DEV
    MemoryMonitor mem_monitor(100);  // sample every 100 ms
    mem_monitor.start(MemoryMonitor::next_csv_path(".", "mem_usage_cpu"));
    try {
#endif
        run_tasks(mega_ag, pool, context, available_data, options);
#ifdef LATTISENSE_DEV
    } catch (...) {
        mem_monitor.stop();
        throw;
    }
    mem_monitor.stop();
#endif

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
#ifdef LATTISENSE_DEV
    std::cout << "Run CPU mega_ag time: " << duration.count() << " milliseconds" << std::endl;
#endif
}

template <HEScheme SchemeType>
void _run_mega_ag(gsl::span<CArgument> input_args,
                  gsl::span<CArgument> output_args,
                  const MegaAG& mega_ag,
                  ProgressCallback progress_cb = nullptr,
                  const std::atomic<bool>* cancel_flag = nullptr) {
    if constexpr (SchemeType == HEScheme::CKKS) {
        using TContext = CkksContext;
        _run_mega_ag_impl<SchemeType, TContext>(input_args, output_args, mega_ag, progress_cb, cancel_flag);
    } else {
        using TContext = BfvContext;
        _run_mega_ag_impl<SchemeType, TContext>(input_args, output_args, mega_ag, progress_cb, cancel_flag);
    }
}

class FheCpuTask {
public:
    FheCpuTask(const std::string& project_path) : mega_ag_(MegaAG::load(project_path, Processor::CPU)) {}

    ~FheCpuTask() {}

    void bind_custom_executors(const std::unordered_map<std::string, ExecutorFunc>& custom_executors) {
        mega_ag_.bind_custom_executors(custom_executors);
    }

    void bind_abi_bridge_executors(const ExecutorFunc& abi_export, const ExecutorFunc& abi_import) {
        mega_ag_.bind_abi_bridge_executors(abi_export, abi_import);
    }

    void request_cancel() noexcept {
        std::lock_guard<std::mutex> lock(cancel_mutex_);
        if (cancel_flag_) {
            cancel_flag_->store(true);
        }
    }

    int run(gsl::span<CArgument> input_args, gsl::span<CArgument> output_args, ProgressCallback progress_cb = nullptr) {
        std::lock_guard<std::mutex> run_lock(run_mutex_);
        auto cancel_flag = std::make_shared<std::atomic<bool>>(false);
        {
            std::lock_guard<std::mutex> lock(cancel_mutex_);
            cancel_flag_ = cancel_flag;
        }

        try {
            switch (mega_ag_.algo) {
                case Algo::ALGO_BFV:
                    _run_mega_ag<HEScheme::BFV>(input_args, output_args, mega_ag_, progress_cb, cancel_flag.get());
                    break;
                case Algo::ALGO_CKKS:
                    _run_mega_ag<HEScheme::CKKS>(input_args, output_args, mega_ag_, progress_cb, cancel_flag.get());
                    break;
                default: throw std::invalid_argument("algo not supported"); break;
            }
        } catch (const mega_ag_runner::TaskCancelled&) {
            clear_cancel_flag(cancel_flag);
            return FHE_TASK_CANCELLED;
        } catch (...) {
            clear_cancel_flag(cancel_flag);
            throw;
        }

        clear_cancel_flag(cancel_flag);
        return FHE_TASK_OK;
    }

protected:
    void clear_cancel_flag(const std::shared_ptr<std::atomic<bool>>& cancel_flag) noexcept {
        std::lock_guard<std::mutex> lock(cancel_mutex_);
        if (cancel_flag_ == cancel_flag) {
            cancel_flag_.reset();
        }
    }

    MegaAG mega_ag_;
    std::shared_ptr<std::atomic<bool>> cancel_flag_;
    std::mutex cancel_mutex_;
    std::mutex run_mutex_;
};
};  // namespace cpu_wrapper

namespace {
thread_local std::exception_ptr cpu_task_error;
}

void rethrow_fhe_cpu_task_error() {
    if (cpu_task_error) std::rethrow_exception(cpu_task_error);
    throw std::runtime_error("CPU task failed without an error");
}

extern "C" {
#ifndef LATTISENSE_ENABLE_GPU
int begin_fhe_gpu_resource_release(int) { return FHE_TASK_OK; }
int finish_fhe_gpu_resource_release(int) { return FHE_TASK_OK; }
#endif

const char* fhe_cpu_task_last_error(void) {
    if (!cpu_task_error) return "";
    try { std::rethrow_exception(cpu_task_error); }
    catch (const std::exception& error) { return error.what(); }
    catch (...) { return "Unknown CPU task exception"; }
}

fhe_task_handle create_fhe_cpu_task(const char* project_path) try {
    ConfigureGoCPUDefaultGC();
    cpu_wrapper::FheCpuTask* task = new cpu_wrapper::FheCpuTask(project_path);
    return (fhe_task_handle)task;
} catch (...) {
    cpu_task_error = std::current_exception();
    return nullptr;
}

void release_fhe_cpu_task(fhe_task_handle handle) {
    cpu_wrapper::FheCpuTask* task = (cpu_wrapper::FheCpuTask*)handle;
    delete task;
}

void cancel_fhe_cpu_task(fhe_task_handle handle) {
    cpu_wrapper::FheCpuTask* task = (cpu_wrapper::FheCpuTask*)handle;
    if (task) {
        task->request_cancel();
    }
}

int bind_cpu_task_custom_executors(fhe_task_handle handle,
                                    const char** custom_types,
                                    void** executors,
                                    uint64_t n_executors) try {
    cpu_wrapper::FheCpuTask* task = (cpu_wrapper::FheCpuTask*)handle;
    std::unordered_map<std::string, ExecutorFunc> custom_executors;
    for (uint64_t i = 0; i < n_executors; i++) {
        ExecutorFunc* executor_ptr = reinterpret_cast<ExecutorFunc*>(executors[i]);
        custom_executors[std::string(custom_types[i])] = *executor_ptr;
    }
    task->bind_custom_executors(custom_executors);
    return FHE_TASK_OK;
} catch (...) {
    cpu_task_error = std::current_exception();
    return FHE_TASK_ERROR;
}

int bind_cpu_task_abi_bridge_executors(fhe_task_handle handle, void* abi_export_executor, void* abi_import_executor) try {
    cpu_wrapper::FheCpuTask* task = (cpu_wrapper::FheCpuTask*)handle;
    ExecutorFunc* export_executor = reinterpret_cast<ExecutorFunc*>(abi_export_executor);
    ExecutorFunc* import_executor = reinterpret_cast<ExecutorFunc*>(abi_import_executor);
    task->bind_abi_bridge_executors(*export_executor, *import_executor);
    return FHE_TASK_OK;
} catch (...) {
    cpu_task_error = std::current_exception();
    return FHE_TASK_ERROR;
}

int run_fhe_cpu_task(fhe_task_handle handle,
                     CArgument* input_args,
                     uint64_t n_in_args,
                     CArgument* output_args,
                     uint64_t n_out_args,
                     progress_callback_t progress_cb,
                     void* user_data) try {
    cpu_wrapper::FheCpuTask* task = (cpu_wrapper::FheCpuTask*)handle;
    gsl::span<CArgument> input_arg_span{input_args, n_in_args};
    gsl::span<CArgument> output_arg_span{output_args, n_out_args};

    // Wrap C callback into ProgressCallback (std::function)
    ProgressCallback cb;
    if (progress_cb) {
        cb = [progress_cb, user_data](int completed, int total) { progress_cb(completed, total, user_data); };
    }
    return task->run(input_arg_span, output_arg_span, cb);
} catch (...) {
    cpu_task_error = std::current_exception();
    return FHE_TASK_ERROR;
}
}  // extern "C"
