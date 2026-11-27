"""Adapter for the existing exact-rule Open5GS lab controller.

Run under the owning controller's Linux credentials. The caller provides an
owner-trusted fresh session/policy reader. The kernel write and durable receipt
are not one transaction: a crash in that gap stays unknown, never replayed.
An absent DROP after restart is not proof that this operation removed it.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from agent.lifecycle import digest, require, validate_receipt


class ForwardingAdapter:
    def __init__(self, backend, context_reader, receipts: Path):
        require(receipts.is_dir(), 'receipt_directory_missing')
        self.backend, self.context_reader, self.receipts = backend, context_reader, receipts

    def current(self, request: dict) -> dict:
        state = self.backend.inspect()
        require(state['safe_to_manage'] and state['initialized'] and state['drop_present'], 'no_manageable_owned_drop')
        require(request['target']['resource_id'] == 'CQR_EXPERIMENT/exact-owned-drop'
                and request['action_id'] == 'remove_exact_owned_drop'
                and request['action_contract'] == 'cqr-exact-drop-v1' and request['arguments'] == {},
                'unsupported_forwarding_scope')
        context = self.context_reader()
        return {'target': {'resource_id': 'CQR_EXPERIMENT/exact-owned-drop', 'expected_version': state['rule_hash']},
                'service_epoch': context['service_epoch'], 'policy_version': context['policy_version']}

    def _path(self, request):
        return self.receipts / (digest(request) + '.json')

    def apply(self, request: dict) -> dict:
        # Recheck context at the owner. The backend then rechecks rule version
        # under its writer lock; no atomic SMF/kernel transaction is implied.
        require(self.current(request) == {'target': request['target'], 'service_epoch': request['service_epoch'],
                                         'policy_version': request['policy_version']}, 'owner_precondition_changed')
        raw, code = self.backend.perform('repair', request['target']['expected_version'], return_receipt=True)
        require(code == 0 and raw.get('changed') is True and raw.get('postcondition_verified') is True,
                'forwarding_effect_not_confirmed')
        receipt = {'schema': 'telco-operation-receipt-v1', 'receipt_id': 'core-' + digest(request),
                   'operation_id': request['operation_id'], 'request_sha256': digest(request),
                   'owner_id': request['owner_id'], 'service_id': request['service_id'],
                   'service_epoch': request['service_epoch'], 'outcome': 'applied',
                   'effect_id': 'exact-drop-' + digest(raw), 'resource_version': raw['after_rule_hash'],
                   'reason': 'owned_drop_removed_not_service_verified', 'observed_wall_ns': time.time_ns()}
        validate_receipt(receipt, request)
        with self._path(request).open('x') as f:
            json.dump({'receipt': receipt, 'controller_record': raw}, f)
            f.flush(); os.fsync(f.fileno())
        fd = os.open(self.receipts, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
        return receipt

    def reconcile(self, request: dict) -> dict | None:
        path = self._path(request)
        if not path.exists(): return None
        require(not path.is_symlink(), 'receipt_symlink')
        receipt = json.loads(path.read_text())['receipt']
        return validate_receipt(receipt, request)
