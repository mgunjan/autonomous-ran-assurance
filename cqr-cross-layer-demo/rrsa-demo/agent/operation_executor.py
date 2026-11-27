"""Requester-side durable execution over an injected, authenticated owner client.

No signing key or actuator belongs here. A client must authenticate its peer and
validate response provenance; hash binding alone does not authenticate an owner.
"""
from __future__ import annotations

from typing import Protocol

from .lifecycle import require, validate_receipt
from .operation_journal import OperationJournal


class OwnerClient(Protocol):
    def execute(self, request: dict, token: dict) -> dict: ...
    def status(self, request: dict) -> dict: ...


class OperationExecutor:
    def __init__(self, journal: OperationJournal, client: OwnerClient):
        self.journal, self.client = journal, client

    def dispatch(self, request: dict, token: dict) -> dict:
        self.journal.register(request)
        self.journal.begin_dispatch(request['operation_id'])
        try:
            response = self.client.execute(request, token)
            return self._accept(request, response)
        except Exception:
            state = self.journal.get(request['operation_id'])['state']
            if state in ('dispatch_pending', 'outcome_unknown'):
                self.journal.record_unknown(request['operation_id'], 'owner_response_unknown')
            raise

    def reconcile(self, operation_id: str) -> dict:
        saved = self.journal.get(operation_id)
        require(saved['state'] != 'recorded', 'reconcile_before_dispatch')
        return self._accept(saved['request'], self.client.status(saved['request']))

    def _accept(self, request: dict, response: dict) -> dict:
        require(isinstance(response, dict) and set(response) == {'operation', 'receipt'}, 'invalid_owner_response')
        operation = response['operation']
        require(isinstance(operation, dict) and operation.get('request') == request, 'owner_response_binding')
        receipt = response['receipt']
        if receipt is not None:
            self.journal.record_receipt(request['operation_id'], validate_receipt(receipt, request))
        elif self.journal.get(request['operation_id'])['state'] in ('dispatch_pending', 'outcome_unknown'):
            self.journal.record_unknown(request['operation_id'], 'owner_has_no_effect_receipt')
        return self.journal.get(request['operation_id'])
