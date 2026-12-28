# Copyright (c) 2026 CipherFlow (Shenzhen) Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Delay CPU plaintext-only tasks until their first ciphertext consumer can run."""

import networkx as nx

from frontend.types import DataType, _CompoundComputeNode


def defer_plaintext_tasks(dag: nx.DiGraph) -> nx.DiGraph:
    # Work on compound boundaries: adding operands to an internal encode_pt
    # changes the custom executor contract (some masks require zero operands).
    order = {node: index for index, node in enumerate(nx.topological_sort(dag))}
    for node in list(order):
        if not isinstance(node, _CompoundComputeNode):
            continue
        if not any(op['type'] == 'encode_pt' for op in node.ops):
            continue
        outputs = node._ext_outputs
        if not outputs or any(data.type != DataType.Plaintext for data in outputs):
            continue
        if any(data.type == DataType.Ciphertext for data in node._ext_inputs):
            continue
        consumers = {consumer for data in outputs for consumer in dag.successors(data)}
        if not consumers:
            continue
        # A shared plaintext may be reused by a downstream activation that
        # depends on an earlier use of that same plaintext. Only wait for the
        # first consumer, otherwise the new dependency would create a cycle.
        first = min(consumers, key=order.__getitem__)
        triggers = [data for data in dag.predecessors(first) if data.type == DataType.Ciphertext]
        for data in triggers:
            if data not in node._ext_inputs:
                node._ext_inputs.append(data)
                dag.add_edge(data, node)
    return dag
