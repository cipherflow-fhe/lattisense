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

from __future__ import annotations

import json
import math
import os
import random
import string
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import List

import networkx as nx


class Processor(Enum):
    CPU = 'cpu'
    GPU = 'gpu'


random_ids = set()

GALOIS_GEN = 5
RUNTIME_NUM_THREADS = 32  # CPU pool size and number of collective channels shared by all parties.


class Algo(Enum):
    BFV = 'BFV'
    CKKS = 'CKKS'


class RingType(IntEnum):
    """
    @brief CKKS ring type. Values are aligned with the Go ring.Type and the C++ RingType enum.
    """

    Standard = 0
    ConjugateInvariant = 1


class DataType(Enum):
    Plaintext = 'pt'
    Ciphertext = 'ct'
    EvaluationKey = 'evk'
    SecretKeyShare = 'sk_share'
    PublicKey = 'pk'
    RelinKey = 'rlk'
    GaloisKey = 'glk'


class OperationType(Enum):
    Add = 'add'
    Sub = 'sub'
    Mult = 'mult'
    Relin = 'relin'
    Rescale = 'rescale'
    DropLevel = 'drop_level'
    RotateCol = 'rotate_col'
    RotateRow = 'rotate_row'
    Conjugate = 'conjugate'
    CmpacSum = 'cmpac_sum'
    CmpSum = 'cmp_sum'
    Bootstrap = 'bootstrap'
    CollectiveRefresh = 'collective_refresh'
    CollectiveKeySwitch = 'collective_key_switch'
    EncodeRingt = 'encode_ringt'
    ExportToAbi = 'export_to_abi'
    ImportFromAbi = 'import_from_abi'
    LoadToBackend = 'load_to_backend'
    StoreFromBackend = 'store_from_backend'


@dataclass
class LocalPartyConfig:
    """Local party ID and the TCP addresses of all parties, including this one."""

    party_id: int
    peers: dict[int, str]  # Party ID -> host:port
    evaluator_party_id: int

    def __post_init__(self) -> None:
        if self.party_id not in self.peers:
            raise ValueError(f'Local party {self.party_id} is missing from the peer list.')
        if self.evaluator_party_id not in self.peers:
            raise ValueError(f'Evaluator party {self.evaluator_party_id} is missing from the peer list.')

    @property
    def party_count(self) -> int:
        return len(self.peers)


@dataclass
class Metadata:
    is_ringt: bool = False
    is_batched: bool = True
    degree: int = 0
    level: int = 0
    log_slots: int = -1
    scale: float = 1.0
    is_ntt: bool = True
    mform_bits: int = 0

    def copy(self) -> 'Metadata':
        return Metadata(
            is_ringt=self.is_ringt,
            is_batched=self.is_batched,
            degree=self.degree,
            level=self.level,
            log_slots=self.log_slots,
            scale=self.scale,
            is_ntt=self.is_ntt,
            mform_bits=self.mform_bits,
        )

    def to_json_dict(self) -> dict:
        return {
            'is_ringt': self.is_ringt,
            'is_batched': self.is_batched,
            'degree': self.degree,
            'level': self.level,
            'log_slots': self.log_slots,
            'scale': self.scale,
            'is_ntt': self.is_ntt,
            'mform_bits': self.mform_bits,
        }


def reset_node_state() -> None:
    global random_ids
    random_ids = set()


def random_id():
    while True:
        asc = ''.join(random.choices(string.ascii_lowercase, k=12))
        if asc not in random_ids:
            random_ids.add(asc)
            break
    return asc


class Param:
    def __init__(self, algo: Algo, log_n: int):
        self.algo: Algo = algo
        self.log_n: int = log_n
        self.n: int = 1 << log_n
        self.p: list[int] = []
        self.q: list[int] = []
        self.max_level: int = -1
        self._param_category: str | None = None

    def get_max_sp_level(self):
        return len(self.p) - 1

    def to_json_dict(self) -> dict:
        return {'log_n': self.log_n, 'max_level': self.max_level, 'q': self.q, 'p': self.p}

    def _load_parameter(self):
        parameter_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'parameter.json')

        with open(parameter_path, 'r') as f:
            parameters = json.load(f)

        if self.algo.value not in parameters:
            raise ValueError(f'Unsupported algorithm type: {self.algo.value}')

        algo_params = parameters[self.algo.value]
        if self._param_category is not None:
            algo_params = algo_params[self._param_category]
        if str(self.log_n) not in algo_params:
            raise ValueError(f'Unsupported log_n value for algorithm {self.algo.value}: {self.log_n}')

        return algo_params[str(self.log_n)]


class BfvParam(Param):
    def __init__(self, log_n: int):
        super().__init__(Algo.BFV, log_n)
        self.t: int = -1

    @classmethod
    def create_default_param(cls, log_n: int, **kwargs):
        instance = cls(log_n, **kwargs)

        param_json = instance._load_parameter()

        for p in param_json['p']:
            instance.p.append(p)
        for q in param_json['q']:
            instance.q.append(q)
        instance.t = param_json['t']

        instance.max_level = param_json['max_level']

        return instance

    @classmethod
    def create_custom_param(cls, log_n: int, q: List[int], p: List[int], t: int, **kwargs):
        instance = cls(log_n, **kwargs)
        instance.q = q
        instance.p = p
        instance.t = t
        instance.max_level = len(q) - 1
        return instance

    def to_json_dict(self) -> dict:
        d = super().to_json_dict()
        d['t'] = self.t
        return d


class CkksParam(Param):
    def __init__(self, log_n: int, log_scale: int = 0):
        super().__init__(Algo.CKKS, log_n)
        self.log_default_scale: int = log_scale
        self.default_scale: float = 1 << log_scale
        self.enable_bootstrapping: bool = False
        self.ring_type: RingType = RingType.Standard

    def set_log_scale(self, log_scale: int):
        self.log_default_scale = log_scale
        self.default_scale = 1 << log_scale

    def log_max_slots(self) -> int:
        # The conjugate-invariant ring encodes N slots, the standard ring N/2.
        return self.log_n if self.ring_type == RingType.ConjugateInvariant else self.log_n - 1

    @classmethod
    def create_default_param(
        cls, log_n: int, ring_type: RingType = RingType.Standard, enable_bootstrapping: bool = False, **kwargs
    ):
        instance = cls(log_n, **kwargs)
        instance._param_category = 'bootstrapped' if enable_bootstrapping else 'non-bootstrapped'
        instance.enable_bootstrapping = enable_bootstrapping

        param_json = instance._load_parameter()

        for p in param_json['p']:
            instance.p.append(p)
        for q in param_json['q']:
            instance.q.append(q)

        instance.max_level = param_json['max_level']
        instance.log_default_scale = param_json['log_default_scale']
        instance.default_scale = 1 << instance.log_default_scale
        instance.ring_type = RingType(ring_type)

        return instance

    @classmethod
    def create_custom_param(
        cls,
        log_n: int,
        q: List[int],
        p: List[int],
        log_scale: int = 0,
        ring_type: RingType = RingType.Standard,
        **kwargs,
    ):
        instance = cls(log_n, log_scale, **kwargs)
        instance.q = q
        instance.p = p
        instance.max_level = len(q) - 1
        instance.ring_type = RingType(ring_type)
        return instance

    def to_json_dict(self) -> dict:
        d = super().to_json_dict()
        d['log_default_scale'] = self.log_default_scale
        d['enable_bootstrapping'] = self.enable_bootstrapping
        d['ring_type'] = int(self.ring_type)
        return d


class _MultipartyParamMixin:
    def __init__(self, *args, noise_flooding_sigma: float, **kwargs):
        super().__init__(*args, **kwargs)
        self.noise_flooding_sigma = noise_flooding_sigma
        self.local_party_config: LocalPartyConfig | None = None

    @property
    def noise_flooding_sigma(self) -> float:
        return self._noise_flooding_sigma

    @noise_flooding_sigma.setter
    def noise_flooding_sigma(self, sigma: float) -> None:
        if type(sigma) not in (int, float) or sigma <= 0 or not math.isfinite(sigma * sigma):
            raise ValueError('Multiparty tasks require a finite, positive noise_flooding_sigma.')
        self._noise_flooding_sigma = float(sigma)

    def set_local_party_config(self, config: LocalPartyConfig | None) -> None:
        self.local_party_config = config

    def to_json_dict(self) -> dict:
        result = super().to_json_dict()
        result['noise_flooding_sigma'] = self.noise_flooding_sigma
        return result


class MultipartyBfvParam(_MultipartyParamMixin, BfvParam):
    """BFV parameters for multiparty tasks. Both factories require noise_flooding_sigma."""


class MultipartyCkksParam(_MultipartyParamMixin, CkksParam):
    """CKKS parameters for multiparty tasks. Both factories require noise_flooding_sigma."""

    def set_local_party_config(self, config: LocalPartyConfig | None) -> None:
        super().set_local_party_config(config)
        if config is not None:
            self.enable_bootstrapping = False

    def get_minimum_level_for_refresh(self, scale: float) -> int:
        """Return the minimum collective refresh input level for the ciphertext scale."""
        if self.local_party_config is None:
            raise ValueError('CKKS refresh requires a local party configuration.')
        party_count = self.local_party_config.party_count
        if not math.isfinite(scale) or scale < 1:
            raise ValueError('CKKS refresh scale must be finite and at least one.')
        if party_count < 2:
            raise ValueError('CKKS refresh requires at least two parties.')

        # Match Lattigo's 128-bit statistical masking bound.
        log_bound = 128 + math.ceil(math.log2(scale))
        max_bound = math.ceil(log_bound + math.log2(party_count))
        log_q = 0.0
        for level, modulus in enumerate(self.q):
            log_q += math.log2(modulus)
            if log_q >= max_bound:
                return level
        raise ValueError('CKKS modulus chain is too short for refresh at this scale and party count.')


class Argument:
    """
    @class Argument
    @brief Describes input, output, and offline input data arguments for a task.
    """

    def __init__(self, arg_id: str, data: 'DataNode | list') -> None:
        """
        @brief Constructor.
        @param arg_id: Custom argument ID.
        @param data: Data. Can be a single data node, a list/tuple of data nodes, or nested lists/tuples.
        """

        if not isinstance(arg_id, str):
            raise ValueError(f'Argument id should be str. Please check your argument-id "{arg_id}".')
        self.id = arg_id
        if not data:
            raise ValueError('Argument data can not be none. Please check your argument-id.')
        if isinstance(data, DataNode):
            self.data: list = [data]
        else:
            assert isinstance(data, list)
            self.data = data


class DataNode:
    """
    @class DataNode
    @brief Data node base class.

    Base class for all data nodes, containing only basic attributes: type and id.
    """

    def __init__(self, type, id='') -> None:
        """
        @brief Constructor.
        @param type: Node type.
        @param id: Node ID.
        """
        self.type = type
        self.id: str = id
        if self.id == '':
            self.id = random_id()

    def __repr__(self) -> str:
        return self.id


class FheDataNode(DataNode):
    """
    @class FheDataNode
    @brief FHE data node type; use its subclasses in practice.
    """

    def __init__(self, type: DataType, metadata: Metadata, id='') -> None:
        super().__init__(type=type, id=id)
        self.metadata = metadata

    def to_json_dict(self) -> dict:
        d = {
            'type': self.type.value,
        }
        d.update(self.metadata.to_json_dict())
        if hasattr(self, 'sp_level'):
            d['sp_level'] = self.sp_level
        if hasattr(self, 'key_role'):
            d['key_role'] = self.key_role
        if isinstance(self, GaloisKeyNode):
            d['galois_element'] = self.galois_element
        return d


class CustomDataNode(DataNode):
    """
    @class CustomDataNode
    @brief Custom data node type.

    Allows users to create data nodes with custom types and attributes.
    """

    def __init__(self, type: str, id='', attributes: dict | None = None) -> None:
        """
        @brief Constructor.
        @param type: String identifier for the custom data type.
        @param id: Node ID.
        @param attributes: Custom attribute dictionary; can contain arbitrary key-value pairs.
        """
        super().__init__(type=type, id=id)
        self.attributes = attributes if attributes is not None else {}

    def __repr__(self) -> str:
        return f'(custom_{self.type}, {self.id})'

    def to_json_dict(self) -> dict:
        d = {
            'type': self.type,
            'is_custom': True,
        }
        if self.attributes:
            d['attributes'] = self.attributes
        return d


class PlaintextNode(FheDataNode):
    """
    @class PlaintextNode
    @brief Plaintext type.
    """

    def __init__(self, type, id='', level=0, is_ringt=True, is_batched=True) -> None:
        if is_ringt and level != 0:
            raise ValueError('ring-t plaintext level must be 0')
        metadata = Metadata(
            is_ringt=is_ringt,
            is_batched=is_batched,
            degree=0,
            level=level,
            is_ntt=not is_ringt,
            mform_bits=0,
        )
        super().__init__(type=type, metadata=metadata, id=id)


class BfvPlaintextNode(PlaintextNode):
    """
    @class BfvPlaintextNode
    @brief BFV plaintext type.
    """

    @staticmethod
    def _validate_log_slots(log_slots: int, param: BfvParam) -> None:
        if log_slots < 0:
            raise ValueError(f'log_slots must be non-negative, got {log_slots}')
        slots = 1 << log_slots
        if slots > param.n:
            raise ValueError(f'slots must be in range (0, {param.n}], got {slots}')

    def __init__(self, id='', level=0, is_ringt=True, is_batched=True, log_slots: int = -1) -> None:
        param = _current_param()
        if param is None:
            raise RuntimeError('Please call set_fhe_param() before creating BFV plaintext.')
        if not isinstance(param, BfvParam):
            raise ValueError('BFV plaintext requires BFV parameters.')
        if log_slots == -1:
            log_slots = int(math.log2(param.n))
        self._validate_log_slots(log_slots, param)
        super().__init__(DataType.Plaintext, id, level, is_ringt, is_batched)
        self.metadata.log_slots = log_slots


class CkksPlaintextNode(PlaintextNode):
    """
    @class CkksPlaintextNode
    @brief CKKS plaintext type.
    """

    @staticmethod
    def _validate_log_slots(log_slots: int, param: CkksParam) -> None:
        if log_slots < 0:
            raise ValueError(f'log_slots must be non-negative, got {log_slots}')
        max_slots = 1 << param.log_max_slots()
        slots = 1 << log_slots
        if slots > max_slots:
            raise ValueError(f'slots must be in range (0, {max_slots}], got {slots}')

    def __init__(
        self,
        id='',
        level=0,
        is_ringt=True,
        is_batched=True,
        log_slots: int = -1,
        scale: float = 0.0,
    ) -> None:
        param = _current_param()
        if param is None:
            raise RuntimeError('Please call set_fhe_param() before creating CKKS plaintext.')
        if not isinstance(param, CkksParam):
            raise ValueError('CKKS plaintext requires CKKS parameters.')
        if log_slots == -1:
            log_slots = param.log_max_slots()
        if scale == 0.0:
            scale = param.default_scale
        self._validate_log_slots(log_slots, param)
        super().__init__(DataType.Plaintext, id, level, is_ringt, is_batched)
        self.metadata.log_slots = log_slots
        self.metadata.scale = scale


class CiphertextNode(FheDataNode):
    """
    @class CiphertextNode
    @brief Ciphertext type.
    """

    def __init__(self, level, type=DataType.Ciphertext, id='', degree=1) -> None:
        metadata = Metadata(is_ringt=False, is_batched=True, degree=degree, level=level)
        super().__init__(type=type, metadata=metadata, id=id)


class BfvCiphertextNode(CiphertextNode):
    """
    @class BfvCiphertextNode
    @brief BFV ciphertext type, containing 2 polynomials.
    """

    def __init__(self, level, id='', degree=1, log_slots: int = -1) -> None:
        param = _current_param()
        if param is None:
            raise RuntimeError('Please call set_fhe_param() before creating BFV ciphertext.')
        if not isinstance(param, BfvParam):
            raise ValueError('BFV ciphertext requires BFV parameters.')
        if log_slots == -1:
            log_slots = int(math.log2(param.n))
        BfvPlaintextNode._validate_log_slots(log_slots, param)
        super().__init__(level=level, type=DataType.Ciphertext, id=id, degree=degree)
        self.metadata.log_slots = log_slots


class CkksCiphertextNode(CiphertextNode):
    """
    @class CkksCiphertextNode
    @brief CKKS ciphertext type, containing 2 polynomials.
    """

    def __init__(self, level, id='', degree=1, log_slots: int = -1, scale: float = 0.0) -> None:
        param = _current_param()
        if param is None:
            raise RuntimeError('Please call set_fhe_param() before creating CKKS ciphertext.')
        if not isinstance(param, CkksParam):
            raise ValueError('CKKS ciphertext requires CKKS parameters.')
        if log_slots == -1:
            log_slots = param.log_max_slots()
        if scale == 0.0:
            scale = param.default_scale
        CkksPlaintextNode._validate_log_slots(log_slots, param)
        super().__init__(level=level, type=DataType.Ciphertext, id=id, degree=degree)
        self.metadata.log_slots = log_slots
        self.metadata.scale = scale


def _current_param():
    try:
        from . import custom_task
    except ImportError:
        import custom_task
    return custom_task.g_param


class EvaluationKeyNode(FheDataNode):
    """
    @class EvaluationKeyNode
    @brief Evaluation key type.
    """

    def __init__(self, level, id='', type=DataType.EvaluationKey, key_role: str = '') -> None:
        param = _current_param()
        assert param is not None
        metadata = Metadata(is_ringt=False, is_batched=True, degree=1, level=level, mform_bits=64)
        super().__init__(type=type, metadata=metadata, id=id)
        self.sp_level = param.get_max_sp_level()
        if key_role == 'bootstrap':
            self.sp_level = -1
        if key_role:
            self.key_role = key_role


class PublicKeyNode(FheDataNode):
    def __init__(self, level: int, id: str = '') -> None:
        param = _current_param()
        if param is None:
            raise RuntimeError('Please call set_fhe_param() before creating a public key.')
        if type(level) is not int or not 0 <= level <= param.max_level:
            raise ValueError('Public key level is outside the parameter range.')
        super().__init__(type=DataType.PublicKey, metadata=Metadata(level=level), id=id)


class SecretKeyShareNode(EvaluationKeyNode):
    def __init__(self, level: int) -> None:
        super().__init__(id='sk_share', level=level, type=DataType.SecretKeyShare)


class RelinKeyNode(EvaluationKeyNode):
    """
    @class RelinKeyNode
    @brief Relinearization key type.
    """

    def __init__(self, level, id='rlk_ntt', key_role: str = '') -> None:
        param = _current_param()
        assert param is not None
        super().__init__(id=id, level=level, type=DataType.RelinKey, key_role=key_role)


class GaloisKeyNode(EvaluationKeyNode):
    """
    @class GaloisKeyNode
    @brief Galois key type.
    """

    def __init__(self, id, level, key_role: str = '') -> None:
        param = _current_param()
        assert param is not None
        super().__init__(id=id, level=level, type=DataType.GaloisKey, key_role=key_role)
        self.galois_element = int(self.id.split('_')[-1]) if 'col' in self.id else (param.n << 1) - 1


class ComputeNode:
    """
    @class ComputeNode
    @brief Compute node base class.

    Base class for all compute nodes, containing only basic attributes: type and id.
    """

    def __init__(self, type) -> None:
        """
        @brief Constructor.
        @param type: Operation type.
        """
        self.type = type
        self.id = random_id()

    def __repr__(self):
        return f'({self.type}, {self.id})'


class _CompoundComputeNode:
    def __init__(self, on_cpu: bool, ops: list[dict], ext_inputs: list, ext_outputs: list) -> None:
        self.id = random_id()
        self.ops = ops
        self._ext_inputs = ext_inputs
        self._ext_outputs = ext_outputs
        self.on_cpu = on_cpu
        self.priority = 0

    def __repr__(self):
        return f'(compound_compute, {self.id})'

    def to_json_dict(self, dag: nx.DiGraph) -> dict:
        return {
            'ops': self.ops,
            'inputs': [d.id for d in self._ext_inputs],
            'outputs': [d.id for d in self._ext_outputs],
        }


class FheComputeNode(ComputeNode):
    """
    @class FheComputeNode
    @brief FHE compute node type.

    Contains FHE operation types with attributes like compressed_block_info.
    """

    def __init__(self, type: OperationType) -> None:
        """
        @brief Constructor.
        @param type: OperationType enum value.
        """
        super().__init__(type=type)

    def __repr__(self):
        return f'({self.type.value}, {self.id})'

    def to_json_dict(self, dag: nx.DiGraph) -> dict:
        d = {
            'type': self.type.value,
            'inputs': [y.id for y in dag.predecessors(self)],
            'outputs': [s.id for s in dag.successors(self)],
        }
        if isinstance(self, RotateColNode):
            d['steps'] = self.steps
            d['use_naf_decomposed_rotation_keys'] = self.use_naf_decomposed_rotation_keys
        elif isinstance(self, DropLevelNode):
            d['drop_level'] = self.drop_level
        elif isinstance(self, (CollectiveRefreshNode, CollectiveKeySwitchNode)):
            d['output_party_id'] = self.output_party_id
        elif isinstance(self, (CmpSumComputeNode, CmpacSumComputeNode)):
            d['sum_cnt'] = self.sum_cnt
        if hasattr(self, 'scalar'):
            d['scalar'] = [self.scalar.real, self.scalar.imag] if isinstance(self.scalar, complex) else self.scalar
        return d


class CustomComputeNode(ComputeNode):
    """
    @class CustomComputeNode
    @brief Opaque custom compute node type.

    Allows users to create compute nodes with custom attributes and metadata.
    The runtime does not know the operation semantics; users bind executors explicitly.
    """

    def __init__(self, type: str, attributes: dict | None = None) -> None:
        """
        @brief Constructor.
        @param type: String identifier for the custom operation type.
        @param attributes: Custom attribute dictionary; can contain arbitrary key-value pairs.
        """
        super().__init__(type=type)
        self.attributes = attributes if attributes is not None else {}

    def __repr__(self):
        return f'(custom_{self.type}, {self.id})'

    def to_json_dict(self, dag: nx.DiGraph) -> dict:
        d = {
            'type': self.type,
            'is_custom': True,
            'inputs': [y.id for y in dag.predecessors(self)],
            'outputs': [s.id for s in dag.successors(self)],
        }
        if self.attributes:
            d['attributes'] = self.attributes
        return d


class CmpSumComputeNode(FheComputeNode):
    """
    @class CmpSumComputeNode
    @brief CmpSum compute node type.
    """

    def __init__(self, sum_cnt) -> None:
        super().__init__(type=OperationType.CmpSum)
        self.sum_cnt = sum_cnt


class CmpacSumComputeNode(FheComputeNode):
    """
    @class CmpacSumComputeNode
    @brief CmpacSum compute node type.
    """

    def __init__(self, sum_cnt) -> None:
        super().__init__(type=OperationType.CmpacSum)
        self.sum_cnt = sum_cnt


class RotateColNode(FheComputeNode):
    """
    @class RotateColNode
    @brief Column rotation node type.
    """

    def __init__(self, steps: list[int] | int, use_naf_decomposed_rotation_keys: bool = True) -> None:
        super().__init__(type=OperationType.RotateCol)
        self.steps = [steps] if isinstance(steps, int) else steps
        self.use_naf_decomposed_rotation_keys = use_naf_decomposed_rotation_keys


class RotateRowNode(FheComputeNode):
    """
    @class RotateRowNode
    @brief Row rotation node type.
    """

    def __init__(self) -> None:
        super().__init__(type=OperationType.RotateRow)


class DropLevelNode(FheComputeNode):
    """
    @class DropLevelNode
    @brief Drop-level node type.
    """

    def __init__(self, drop_level: int = 1) -> None:
        super().__init__(type=OperationType.DropLevel)
        self.drop_level = drop_level


class ConjugateNode(FheComputeNode):
    """
    @class ConjugateNode
    @brief Conjugate node type.
    """

    def __init__(self) -> None:
        super().__init__(type=OperationType.Conjugate)


class CollectiveRefreshNode(FheComputeNode):
    def __init__(self, output_party_id: int) -> None:
        super().__init__(type=OperationType.CollectiveRefresh)
        self.output_party_id = output_party_id


class CollectiveKeySwitchNode(FheComputeNode):
    def __init__(self, output_party_id: int) -> None:
        super().__init__(type=OperationType.CollectiveKeySwitch)
        self.output_party_id = output_party_id


KEY_DATA_TYPES: frozenset[DataType] = frozenset(
    {
        DataType.SecretKeyShare,
        DataType.PublicKey,
        DataType.RelinKey,
        DataType.GaloisKey,
        DataType.EvaluationKey,
    }
)
BRIDGE_OP_TYPES: frozenset[OperationType] = frozenset(
    {
        OperationType.ExportToAbi,
        OperationType.ImportFromAbi,
        OperationType.LoadToBackend,
        OperationType.StoreFromBackend,
    }
)


def _type_str(node) -> str:
    t = node.type
    return t.value if hasattr(t, 'value') else t


def is_key_data_node(node) -> bool:
    return node.type in KEY_DATA_TYPES


def is_custom_compute(node) -> bool:
    return isinstance(node, CustomComputeNode)


def is_custom_data_node(node) -> bool:
    return isinstance(node, CustomDataNode)


def is_bridge_compute(node) -> bool:
    return isinstance(node, BridgeComputeNode)


def is_compute_node(node) -> bool:
    return isinstance(node, (ComputeNode, _CompoundComputeNode))


def is_data_node(node) -> bool:
    return isinstance(node, DataNode)


class BridgeDataNode(DataNode):
    is_custom: bool = False

    def __init__(self, node_type: DataType | str) -> None:
        super().__init__(type=node_type)
        self.metadata = Metadata(degree=-1, level=-1)
        self.sp_level: int | None = None
        self.galois_element: int | None = None
        self.key_role: str = ''

    def __repr__(self) -> str:
        return f'(bridge_data, {self.id})'

    def to_json_dict(self) -> dict:
        if self.is_custom:
            d = {
                'type': _type_str(self),
                'is_custom': True,
            }
            attributes = getattr(self, 'attributes', {})
            if attributes:
                d['attributes'] = attributes
        else:
            d = {
                'type': _type_str(self),
            }
            d.update(self.metadata.to_json_dict())
            if self.sp_level is not None:
                d['sp_level'] = self.sp_level
            if self.galois_element is not None:
                d['galois_element'] = self.galois_element
            if self.key_role:
                d['key_role'] = self.key_role
        return d


class ABIDataNode(BridgeDataNode):
    @classmethod
    def create_from(cls, src: DataNode, metadata: Metadata | None = None) -> 'ABIDataNode':
        node = cls(src.type)
        _copy_bridge_data_attrs(node, src, metadata)
        return node


class BackendDataNode(BridgeDataNode):
    def __init__(self, node_type: DataType | str, processor: Processor) -> None:
        assert processor == Processor.GPU
        super().__init__(node_type)
        self.processor = processor

    @classmethod
    def create_from(cls, src: DataNode, processor: Processor, metadata: Metadata | None = None) -> 'BackendDataNode':
        node = cls(src.type, processor)
        _copy_bridge_data_attrs(node, src, metadata)
        return node


def _copy_bridge_data_attrs(dst: BridgeDataNode, src: DataNode, metadata: Metadata | None = None) -> None:
    if is_custom_data_node(src):
        dst.is_custom = True
        dst.attributes = dict(getattr(src, 'attributes', {}))
    else:
        dst.metadata = metadata.copy() if metadata is not None else src.metadata.copy()
        dst.sp_level = getattr(src, 'sp_level', None)
        dst.galois_element = getattr(src, 'galois_element', None)
        dst.key_role = getattr(src, 'key_role', '')


class BridgeComputeNode(ComputeNode):
    def __init__(self, op_type: OperationType) -> None:
        assert op_type in BRIDGE_OP_TYPES
        super().__init__(type=op_type)

    def __repr__(self) -> str:
        return f'(bridge_{self.type.value}, {self.id})'

    def to_json_dict(self, dag) -> dict:
        return {
            'type': self.type.value,
            'inputs': [p.id for p in dag.predecessors(self)],
            'outputs': [s.id for s in dag.successors(self)],
        }


class ExportToAbiNode(BridgeComputeNode):
    def __init__(self) -> None:
        super().__init__(OperationType.ExportToAbi)


class ImportFromAbiNode(BridgeComputeNode):
    def __init__(self) -> None:
        super().__init__(OperationType.ImportFromAbi)


class LoadToBackendNode(BridgeComputeNode):
    def __init__(self, processor: Processor) -> None:
        self.processor = processor
        super().__init__(OperationType.LoadToBackend)


class StoreFromBackendNode(BridgeComputeNode):
    def __init__(self, processor: Processor) -> None:
        self.processor = processor
        super().__init__(OperationType.StoreFromBackend)
