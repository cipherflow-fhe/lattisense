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

import networkx as nx

from frontend.types import (
    RUNTIME_NUM_THREADS,
    CollectiveKeySwitchNode,
    CollectiveRefreshNode,
    Processor,
    _CompoundComputeNode,
)
from .greedy_compound_former import GreedyCompoundFormer
from .priority import compute_properties
from .processor_layout import apply_processor_layout
from .task_context import _TaskContext


def _assign_collective_channels(dag: nx.DiGraph, creation_order: dict[str, int]) -> None:
    # Drain ready non-collective tasks first, then break ties by construction order
    # rather than random node IDs. Materialize the order before adding edges.
    ordered = nx.lexicographical_topological_sort(dag, key=lambda node: creation_order.get(node.id, -1))
    collectives = [node for node in ordered if isinstance(node, _CompoundComputeNode) and node.id in creation_order]
    last_output = {}
    for index, task in enumerate(collectives):
        channel_id = index % RUNTIME_NUM_THREADS + 1  # Channel 0 is reserved for default communication.
        (op,) = task.ops
        op['channel_id'] = channel_id
        previous = last_output.get(channel_id)
        if previous is not None and not dag.has_edge(previous, task):
            # The previous output gates task readiness but is not a collective operand.
            dag.add_edge(previous, task)
            task._ext_inputs.append(previous)
        last_output[channel_id] = task._ext_outputs[0]


def compile_mega_ag(dag: nx.DiGraph, processor: Processor, ctx: _TaskContext) -> nx.DiGraph:
    """Form tasks and assign collective channels before computing scheduling priorities."""
    creation_order = {}
    if ctx.sk_share_sig >= 0:
        creation_order = {
            node.id: i
            for i, node in enumerate(dag)
            if isinstance(node, (CollectiveRefreshNode, CollectiveKeySwitchNode))
        }
    dag = apply_processor_layout(dag, processor, ctx.inputs, ctx.outputs)
    dag = GreedyCompoundFormer(dag, processor, ctx.inputs, ctx.outputs).form()
    if creation_order:
        _assign_collective_channels(dag, creation_order)
    return compute_properties(dag)
