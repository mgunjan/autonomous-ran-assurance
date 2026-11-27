"""Owner-side exact-request authorization, durable dispatch and receipt queries.

Adapter.apply and Adapter.reconcile are owner implementations, not model tools.
A transport failure or owner restart never authorizes another apply. The
adapter must independently bind an effect receipt to the operation; absence of
an effect receipt remains unknown. Endpoint caller authentication belongs to
transport/deployment; this module is the application-level enforcement core.
"""
from __future__ import annotations

from typing import Protocol

from agent.lifecycle import require, validate_receipt, validate_request
from agent.operation_journal import OperationJournal
from controllers.common.permits import verify


class Adapter(Protocol):
    def current(self, request: dict) -> dict: ...
    def apply(self, request: dict) -> dict: ...
    def reconcile(self, request: dict) -> dict | None: ...


class OwningController:
    def __init__(self, journal: OperationJournal, adapter: Adapter, *, key: bytes,
                 issuer: str, owner_id: str, policy_version: str, authority_epoch: str,
                 allowed_builds: set[str], action_contracts: dict[str, str]):
        self.journal, self.adapter = journal, adapter
        self.key, self.issuer, self.owner_id = key, issuer, owner_id
        self.policy_version, self.authority_epoch = policy_version, authority_epoch
        self.allowed_builds, self.action_contracts = set(allowed_builds), dict(action_contracts)

    def execute(self, request: dict, token: dict) -> dict:
        request = validate_request(request)
        verify(request, token, self.key, issuer=self.issuer, audience=self.owner_id)
        require(request['owner_id'] == self.owner_id, 'wrong_owner')
        require(request['authority_epoch'] == self.authority_epoch, 'authority_epoch_changed')
        require(request['policy_version'] == self.policy_version, 'policy_changed')
        require(request['build_sha256'] in self.allowed_builds, 'build_not_qualified')
        require(self.action_contracts.get(request['action_id']) == request['action_contract'], 'action_not_allowed')
        # Register before any call to the adapter; conflicting ID reuse is refused.
        saved = self.journal.register(request)
        if saved['state'] != 'recorded':
            return self.status(request)
        current = self.adapter.current(request)
        require(current == {'target': request['target'], 'service_epoch': request['service_epoch'],
                            'policy_version': request['policy_version']}, 'owner_precondition_changed')
        self.journal.begin_dispatch(request['operation_id'])
        try:
            receipt = validate_receipt(self.adapter.apply(request), request)
            self.journal.record_receipt(request['operation_id'], receipt, source='dispatch')
        except Exception:
            if self.journal.get(request['operation_id'])['state'] in ('dispatch_pending', 'outcome_unknown'):
                self.journal.record_unknown(request['operation_id'], 'adapter_outcome_unknown')
            raise
        return {'operation': self.journal.get(request['operation_id']), 'receipt': receipt}

    def status(self, request: dict) -> dict:
        """Only expose behind a separately authenticated read endpoint.

        It can reconcile an old operation after its write permit expires. It
        never calls apply and does not permit substituting another request.
        """
        request = validate_request(request)
        saved = self.journal.get(request['operation_id'])
        require(saved['request'] == request, 'operation_identity_conflict')
        require(request['owner_id'] == self.owner_id, 'wrong_owner')
        receipt = None
        if saved['state'] != 'recorded':
            receipt = self.adapter.reconcile(request)
            if receipt is not None:
                receipt = validate_receipt(receipt, request)
                self.journal.record_receipt(request['operation_id'], receipt)
        return {'operation': self.journal.get(request['operation_id']), 'receipt': receipt}
