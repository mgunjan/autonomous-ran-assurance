"""Strict operation-recovery objects; identity checks do not authenticate authority."""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

REQUEST_SCHEMA = 'telco-operation-request-v1'
RECEIPT_SCHEMA = 'telco-operation-receipt-v1'
STATES = frozenset({'recorded', 'dispatch_pending', 'outcome_unknown', 'applied', 'refused', 'receipt_conflict'})
PENDING = frozenset({'dispatch_pending', 'outcome_unknown', 'receipt_conflict'})
REQUEST_FIELDS = frozenset({
    'schema', 'operation_id', 'incident_id', 'tenant_id', 'service_id', 'service_epoch', 'intent_version',
    'owner_id', 'action_id', 'action_contract', 'target', 'arguments', 'policy_version', 'build_sha256',
    'authority_epoch', 'permit_sha256', 'proposal_sha256', 'evidence_sha256', 'verification_contract_sha256',
})
RECEIPT_FIELDS = frozenset({
    'schema', 'receipt_id', 'operation_id', 'request_sha256', 'owner_id', 'service_id', 'service_epoch',
    'outcome', 'effect_id', 'resource_version', 'reason', 'observed_wall_ns',
})
MAX_BYTES = 65536


class LifecycleError(ValueError):
    """Stable refusal reason for protocol and journal operations."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise LifecycleError(code)


def identifier(value: Any) -> None:
    require(isinstance(value, str) and 0 < len(value) <= 256
            and value == value.strip() and not any(ord(c) < 32 for c in value), 'invalid_identifier')


def sha256(value: Any) -> None:
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None, 'invalid_digest')


def _json_value(value: Any, depth: int = 0) -> None:
    require(depth <= 16, 'json_depth_exceeded')
    if value is None or isinstance(value, (str, bool)):
        return
    if type(value) is int:
        require(-(2**63) <= value < 2**63, 'json_integer_out_of_range')
    elif type(value) is float:
        require(math.isfinite(value), 'nonfinite_json')
    elif isinstance(value, list):
        for item in value:
            _json_value(item, depth + 1)
    elif isinstance(value, dict):
        require(all(isinstance(k, str) for k in value), 'nonstring_json_key')
        for item in value.values():
            _json_value(item, depth + 1)
    else:
        raise LifecycleError('non_json_value')


def canonical(value: Any) -> str:
    _json_value(value)
    result = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    require(len(result.encode('utf-8')) <= MAX_BYTES, 'object_too_large')
    return result


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def _object(value: Any, fields: frozenset[str]) -> None:
    require(isinstance(value, dict) and set(value) == fields, 'invalid_fields')


def validate_request(value: Any) -> dict:
    _object(value, REQUEST_FIELDS)
    require(value['schema'] == REQUEST_SCHEMA, 'unsupported_request_schema')
    for key in REQUEST_FIELDS - {'schema', 'target', 'arguments'}:
        if key.endswith('_sha256'):
            sha256(value[key])
        else:
            identifier(value[key])
    _object(value['target'], frozenset({'resource_id', 'expected_version'}))
    for field in value['target'].values():
        identifier(field)
    require(isinstance(value['arguments'], dict), 'invalid_arguments')
    return json.loads(canonical(value))


def validate_receipt(value: Any, request: dict) -> dict:
    _object(value, RECEIPT_FIELDS)
    require(value['schema'] == RECEIPT_SCHEMA, 'unsupported_receipt_schema')
    for key in ('receipt_id', 'operation_id', 'owner_id', 'service_id', 'service_epoch', 'reason'):
        identifier(value[key])
    sha256(value['request_sha256'])
    require(type(value['observed_wall_ns']) is int and 0 < value['observed_wall_ns'] < 2**63, 'invalid_receipt_time')
    require(value['outcome'] in ('applied', 'refused', 'unknown'), 'invalid_receipt_outcome')
    for key in ('operation_id', 'owner_id', 'service_id', 'service_epoch'):
        require(value[key] == request[key], 'receipt_binding_mismatch')
    require(value['request_sha256'] == digest(request), 'receipt_binding_mismatch')
    if value['outcome'] == 'applied':
        identifier(value['effect_id'])
        identifier(value['resource_version'])
    else:
        require(value['effect_id'] is None and value['resource_version'] is None, 'ambiguous_receipt_effect')
    return json.loads(canonical(value))
