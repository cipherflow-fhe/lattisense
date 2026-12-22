# Copyright (c) 2025-2026 CipherFlow (Shenzhen) Co., Ltd.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

import os
import sys

current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(current_dir))
sys.path.insert(0, current_dir)

from frontend.custom_task import (
    add,
    collective_key_switch,
    collective_refresh,
    custom_compute,
    drop_level,
    mult,
    process_custom_task,
    relin,
    rescale,
    rotate_cols,
    set_fhe_param,
    sub,
)
from frontend.types import (
    Argument,
    CkksCiphertextNode,
    CkksPlaintextNode,
    CustomDataNode,
    LocalPartyConfig,
    MultipartyCkksParam,
    Processor,
    PublicKeyNode,
)

try:
    from test_config import CPU_OUTPUT_BASE_DIR, GPU_OUTPUT_BASE_DIR
except ImportError:
    CPU_OUTPUT_BASE_DIR = os.path.join(current_dir, 'test_data', 'cpu')
    GPU_OUTPUT_BASE_DIR = os.path.join(current_dir, 'test_data', 'gpu')


_p1 = MultipartyCkksParam.create_default_param(log_n=14, noise_flooding_sigma=3.2)
_p1.set_local_party_config(
    LocalPartyConfig(
        party_id=0,
        peers={0: '127.0.0.1:9000', 1: '127.0.0.1:9001', 2: '127.0.0.1:9002'},
        evaluator_party_id=0,
    )
)
CKKS_PARAMS = [_p1]
PROCESSORS = [Processor.CPU, Processor.GPU]


def _param_tag(param) -> str:
    return f'mp_ckks_param_default_n{param.n}'


class TestTask:
    def test_collective_refresh(self, param, processor):
        set_fhe_param(param)
        min_level = param.get_minimum_level_for_refresh(param.default_scale)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'CKKS_collective_refresh', f'level_{min_level}')

        x = CkksCiphertextNode(id='x', level=min_level + 1)
        before = drop_level(x, output_id='before')
        refreshed = collective_refresh(before, 'refreshed')
        z = drop_level(refreshed, output_id='z')
        process_custom_task(
            input_args=[Argument('in_x', x)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )

    def test_collective_refresh_relin(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'CKKS_collective_refresh_relin')
        x = CkksCiphertextNode(id='x', level=param.max_level)
        y = CkksCiphertextNode(id='y', level=param.max_level)

        xy = collective_refresh(rescale(relin(mult(x, y))), 'xy')
        x2 = collective_refresh(rescale(relin(mult(x, x))), 'x2')
        y2 = collective_refresh(rescale(relin(mult(y, y))), 'y2')
        diff = collective_refresh(sub(x2, y2), 'diff')
        product = collective_refresh(rescale(relin(mult(xy, diff))), 'product')
        z = drop_level(product, output_id='z')
        process_custom_task(
            input_args=[Argument('in_x', x), Argument('in_y', y)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )

    def test_collective_refresh_relin_rotate_cmp_custom(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'CKKS_collective_refresh_relin_rotate_cmp_custom')
        x = CkksCiphertextNode(id='x', level=param.max_level)
        y = CkksCiphertextNode(id='y', level=param.max_level)
        weights = CustomDataNode(type='msg', id='weights')
        encoded = CkksPlaintextNode(id='encoded_weights', level=param.max_level, is_ringt=False)
        custom_compute(inputs=[weights], output=encoded, type='encode_weights')

        xy = collective_refresh(rescale(relin(mult(x, y))), 'xy')
        weighted_x = collective_refresh(rescale(mult(x, encoded)), 'weighted_x')
        left, right = rotate_cols(xy, [1, -1], 'rotated_xy', use_naf_decomposed_rotation_keys=False)
        neighbors = add(left, right, 'neighbors')
        z = rescale(relin(mult(neighbors, weighted_x)), 'z')
        process_custom_task(
            input_args=[Argument('in_x', x), Argument('in_y', y), Argument('in_weights', weights)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )

    def test_collective_key_switch(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'CKKS_collective_key_switch')
        x = CkksCiphertextNode(id='x', level=param.max_level - 1)
        pk = PublicKeyNode(id='pk', level=param.max_level)
        z = collective_key_switch(x, pk, 'z')
        process_custom_task(
            input_args=[Argument('in_x', x), Argument('in_pk', pk)],
            output_args=[Argument('out_z', z)],
            output_instruction_path=task_dir,
            processor=processor,
        )

    def test_refresh_and_key_switch(self, param, processor):
        set_fhe_param(param)
        output_base_dir = CPU_OUTPUT_BASE_DIR if processor == Processor.CPU else GPU_OUTPUT_BASE_DIR
        task_dir = os.path.join(output_base_dir, _param_tag(param), 'CKKS_refresh_and_key_switch')
        x = CkksCiphertextNode(id='x', level=param.max_level)
        pk_a = PublicKeyNode(id='pk_a', level=param.max_level)
        pk_b = PublicKeyNode(id='pk_b', level=param.max_level)
        square = rescale(relin(mult(x, x)))
        refreshed = collective_refresh(square)
        a = collective_key_switch(refreshed, pk_a, 'a')
        b = collective_key_switch(drop_level(refreshed), pk_b, 'b')
        process_custom_task(
            input_args=[Argument('in_x', x), Argument('in_pk_a', pk_a), Argument('in_pk_b', pk_b)],
            output_args=[Argument('out_a', a), Argument('out_b', b)],
            output_instruction_path=task_dir,
            processor=processor,
        )
