# Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
# SPDX-License-Identifier: Apache-2.0

import json
import os
import sys

import pytest

current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(current_dir))
sys.path.insert(0, current_dir)

from frontend.custom_task import (
    collective_key_switch,
    collective_refresh,
    mult_relin,
    process_custom_task,
    rescale,
    set_fhe_param,
)
from frontend.types import (
    RUNTIME_NUM_THREADS,
    Argument,
    BfvCiphertextNode,
    BfvParam,
    LocalPartyConfig,
    MultipartyBfvParam,
    Processor,
    PublicKeyNode,
)

try:
    from test_config import CPU_OUTPUT_BASE_DIR, GPU_OUTPUT_BASE_DIR
except ImportError:
    CPU_OUTPUT_BASE_DIR = os.path.join(current_dir, 'test_data', 'cpu')
    GPU_OUTPUT_BASE_DIR = os.path.join(current_dir, 'test_data', 'gpu')


_p1 = MultipartyBfvParam.create_default_param(log_n=14, noise_flooding_sigma=3.2)
_p1.set_local_party_config(
    LocalPartyConfig(
        party_id=0,
        peers={0: '127.0.0.1:9010', 1: '127.0.0.1:9011', 2: '127.0.0.1:9012'},
        evaluator_party_id=0,
    )
)
BFV_PARAMS = [_p1]
PROCESSORS = [Processor.CPU, Processor.GPU]


def _param_tag(param) -> str:
    return f'mp_bfv_param_default_n{param.n}_t{param.t:x}'


class TestTask:
    def test_collective_refresh(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'BFV_collective_refresh')
        x = BfvCiphertextNode(id='x', level=0)
        z = collective_refresh(x, 'z')
        process_custom_task(
            input_args=[Argument('in_x', x)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )

    def test_collective_refresh_relin(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'BFV_collective_refresh_relin')
        x = BfvCiphertextNode(id='x', level=param.max_level)
        square = rescale(mult_relin(x, x))
        z = collective_refresh(square, 'z')
        process_custom_task(
            input_args=[Argument('in_x', x)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )

    def test_collective_key_switch(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'BFV_collective_key_switch')
        x = BfvCiphertextNode(id='x', level=param.max_level - 1)
        pk = PublicKeyNode(id='pk', level=param.max_level)
        z = collective_key_switch(x, pk, 'z')
        process_custom_task(
            input_args=[Argument('in_x', x), Argument('in_pk', pk)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )
