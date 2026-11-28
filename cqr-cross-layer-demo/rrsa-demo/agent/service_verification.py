"""Epoch- and contract-bound closure over explicit operation inventory and independent probes.

Caller authenticates the observer, supplies the complete required-operation
inventory, and supplies an externally trusted evaluation wall clock (`now_ns`).
All verification policy parameters (`affected`, `protected`, `trusted_observers`,
`max_age_ns`, `minimum_duration_ns`, `minimum_sent`) are bound into
`verification_contract_sha256` on each operation request and verified before
permitting handoff. These predicates cannot discover omitted operations or hidden
harm. No inference from an applied receipt alone, and no automatic incident close.
"""
from __future__ import annotations

from .lifecycle import digest, identifier, require, validate_receipt, validate_request


def build_verification_contract(*, affected: list[str], protected: list[str],
                                trusted_observers: set[str] | list[str],
                                max_age_ns: int, minimum_duration_ns: int,
                                minimum_sent: int) -> dict:
    """Canonical policy contract bound into `request['verification_contract_sha256']`."""
    require(type(max_age_ns) is int and max_age_ns > 0
            and type(minimum_duration_ns) is int and minimum_duration_ns > 0
            and type(minimum_sent) is int and minimum_sent > 0, 'invalid_verification_policy')
    require(bool(affected) and bool(protected) and len(set(affected + protected)) == len(affected + protected),
            'invalid_flow_inventory')
    obs = sorted(set(trusted_observers))
    require(bool(obs), 'missing_operation_or_observer_inventory')
    for item in affected + protected + obs:
        identifier(item)
    return {
        'schema': 'telco-verification-contract-v1',
        'affected': list(affected),
        'protected': list(protected),
        'trusted_observers': obs,
        'max_age_ns': max_age_ns,
        'minimum_duration_ns': minimum_duration_ns,
        'minimum_sent': minimum_sent,
    }


def verify_service(*, requests: list[dict], receipts: list[dict], measurements: list[dict],
                   service_id: str, service_epoch: str, affected: list[str], protected: list[str],
                   trusted_observers: set[str], now_ns: int, max_age_ns: int,
                   minimum_duration_ns: int, minimum_sent: int) -> dict:
    require(type(now_ns) is int and now_ns > 0, 'invalid_verification_policy')
    require(bool(requests) and isinstance(trusted_observers, set) and bool(trusted_observers),
            'missing_operation_or_observer_inventory')
    effective_contract = build_verification_contract(
        affected=affected, protected=protected, trusted_observers=trusted_observers,
        max_age_ns=max_age_ns, minimum_duration_ns=minimum_duration_ns, minimum_sent=minimum_sent,
    )
    effective_contract_sha256 = digest(effective_contract)

    reasons, effects = [], []
    by_id = {}
    for request in requests:
        validate_request(request)
        require(request['operation_id'] not in by_id, 'duplicate_required_operation')
        require((request['service_id'], request['service_epoch']) == (service_id, service_epoch), 'operation_service_mismatch')
        if request['verification_contract_sha256'] != effective_contract_sha256:
            reasons.append('verification_contract_mismatch:' + request['operation_id'])
        by_id[request['operation_id']] = request
    for receipt in receipts:
        require(isinstance(receipt, dict) and receipt.get('operation_id') in by_id, 'unexpected_operation_receipt')
    for op, request in by_id.items():
        found = [validate_receipt(r, request) for r in receipts if r['operation_id'] == op]
        if not found or any(r['outcome'] != 'applied' for r in found):
            reasons.append('operation_not_applied:' + op)
            continue
        if len({(r['effect_id'], r['resource_version']) for r in found}) != 1:
            reasons.append('conflicting_operation_receipts:' + op)
        effects.extend(r['observed_wall_ns'] for r in found)
    after = max(effects, default=now_ns)
    if after > now_ns:
        reasons.append('future_effect_receipt')
    seen = set()
    per_flow = {flow: [] for flow in affected + protected}
    for m in measurements:
        require(isinstance(m, dict) and set(m) == {'id', 'observer', 'service_id', 'service_epoch', 'flow',
                'start_wall_ns', 'end_wall_ns', 'sent', 'received', 'send_errors'}, 'invalid_service_measurement')
        require(isinstance(m['id'], str) and bool(m['id']) and m['id'] not in seen, 'duplicate_measurement')
        seen.add(m['id'])
        require(m['observer'] in trusted_observers, 'untrusted_service_observer')
        require(m['service_id'] == service_id and m['service_epoch'] == service_epoch, 'measurement_service_mismatch')
        require(m['flow'] in per_flow, 'unexpected_flow')
        require(all(type(m[k]) is int and m[k] >= 0 for k in ('start_wall_ns', 'end_wall_ns', 'sent', 'received', 'send_errors')),
                'invalid_measurement_counts_or_time')
        require(m['received'] <= m['sent'] and m['start_wall_ns'] < m['end_wall_ns'] <= now_ns,
                'invalid_measurement_window_or_delivery')
        if m['flow'] in protected and (m['send_errors'] or m['received'] < m['sent']):
            reasons.append('protected_service_harm:' + m['flow'])
        if m['start_wall_ns'] >= after and now_ns - m['end_wall_ns'] <= max_age_ns:
            per_flow[m['flow']].append(m)
    for flow, windows in per_flow.items():
        if not windows:
            reasons.append('missing_post_effect_measurement:' + flow)
        elif any(m['sent'] < minimum_sent or m['send_errors'] or m['received'] != m['sent']
                 or m['end_wall_ns'] - m['start_wall_ns'] < minimum_duration_ns for m in windows):
            reasons.append('service_not_verified:' + flow)
    return {
        'schema': 'telco-service-verification-v1',
        'service_id': service_id,
        'service_epoch': service_epoch,
        'verification_contract_sha256': effective_contract_sha256,
        'verified': not reasons,
        'reasons': sorted(set(reasons)),
        'required_operations': sorted(by_id),
        'measurement_ids': sorted(seen),
        'closure': 'eligible_for_handoff' if not reasons else 'unresolved',
        'limits': (
            'Trusted observer, complete operation inventory, and external wall clock (now_ns) '
            'assumed; no causal proof or automatic incident closure.'
        ),
    }
