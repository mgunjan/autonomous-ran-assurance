"""Run the CQR assurance contract against two local controller fixtures."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from agent.lifecycle import LifecycleError, digest, require
from agent.operation_executor import OperationExecutor
from agent.operation_journal import OperationJournal
from agent.service_verification import build_verification_contract, verify_service
from controllers.common.owner import OwningController
from controllers.common.permits import issue
from controllers.core.forwarding_adapter import ForwardingAdapter

POLICY = "operator-policy-1"
EPOCH = "service-generation-1"
OBSERVER = "fixture-service-probe"
BUILD = digest({"fixture_build": 1})
SERVICE = "demo-service"
RULE = "CQR_EXPERIMENT/exact-owned-drop"
CELL = "ManagedElement=odu-1,GNBDUFunction=du-1,NRCellDU=cell-17"
CELL_ACTION = "unlock_nr_cell_du"
CELL_CONTRACT = "sim-o1-nrcelldu-v1"
O1_DOMAIN = "O-RAN O1 simulation"
ALTERNATE_CASE = "Same state, different writer"
TIMEOUT_CASES = {"lost", "missing", "alternate"}
REFUSED_PRECONDITION_CASES = {"stale_epoch", "target_replaced"}

# Expected owner decision, requester states, effects and handoff eligibility.
CASES = {
    "Verified recovery": ("steady", "applied", ["applied"], 1, True),
    "Service epoch advanced": ("stale_epoch", "refused", ["outcome_unknown"], 0, False),
    "Target replaced": ("target_replaced", "refused", ["outcome_unknown"], 0, False),
    "Reply lost, receipt found": ("lost", "applied", ["outcome_unknown", "applied"], 1, True),
    "Reply lost, no receipt": ("missing", "unknown", ["outcome_unknown", "outcome_unknown"], 1, False),
    "Protected service harmed": ("harm", "applied", ["applied"], 1, False),
    "Verification policy drifted": ("contract_mismatch", "applied", ["applied"], 1, False),
}


class CoreBackend:
    """Supply the simulated rule state expected by the original CQR adapter."""

    def __init__(self):
        self.version = digest({"rule": 1})
        self.effects = 0

    def inspect(self):
        return {"safe_to_manage": True, "initialized": True,
                "drop_present": self.effects == 0, "rule_hash": self.version}

    def perform(self, action, expected, *, return_receipt):
        require(action == "repair" and return_receipt and expected == self.version
                and self.effects == 0, "core_precondition_changed")
        self.effects += 1
        self.version = digest({"rule": 2})
        return {"changed": True, "postcondition_verified": True,
                "after_rule_hash": self.version}, 0


class O1Adapter:
    """Model an SMO-facing O-DU with a narrowly scoped O1 configuration operation."""

    def __init__(self, context):
        self.context = context
        self.version = "fixture-rev-7"
        self.administrative_state = "LOCKED"
        self.effects = 0
        self.receipt = None

    def current(self, request):
        require(request["target"]["resource_id"] == CELL
                and request["action_id"] == CELL_ACTION
                and request["action_contract"] == CELL_CONTRACT
                and request["arguments"] == {"administrativeState": "UNLOCKED"},
                "unsupported_cell_scope")
        return {"target": {"resource_id": CELL, "expected_version": self.version},
                **self.context}

    def apply(self, request):
        require(self.current(request) == {"target": request["target"],
                "service_epoch": request["service_epoch"],
                "policy_version": request["policy_version"]}, "ran_precondition_changed")
        self.unlock_cell()
        self.effects += 1
        request_hash = digest(request)
        self.receipt = {
            "schema": "telco-operation-receipt-v1",
            "receipt_id": "ran-" + request_hash,
            "operation_id": request["operation_id"], "request_sha256": request_hash,
            "owner_id": request["owner_id"], "service_id": request["service_id"],
            "service_epoch": request["service_epoch"], "outcome": "applied",
            "effect_id": "cell-unlock-" + request_hash, "resource_version": self.version,
            "reason": "cell_administrative_state_changed", "observed_wall_ns": time.time_ns(),
        }
        return self.receipt

    def unlock_cell(self):
        require(self.administrative_state == "LOCKED", "fixture_cell_not_locked")
        self.administrative_state = "UNLOCKED"
        self.version = "fixture-rev-8"

    def read_configuration(self):
        return {"resource": CELL, "administrativeState": self.administrative_state}

    def reconcile(self, request):
        if self.receipt and self.receipt["request_sha256"] == digest(request):
            return self.receipt
        return None


class FixtureLink:
    """Record the owner-side observation separately from the requester's view."""

    def __init__(self, owner, mode):
        self.owner, self.mode = owner, mode
        self.decision = "unknown"
        self.reason = None
        self.receipt = None

    def execute(self, request, token):
        if self.mode == "alternate":
            raise TimeoutError("simulated request loss before delivery")
        try:
            result = self.owner.execute(request, token)
        except LifecycleError as error:
            if error.code == "owner_precondition_changed":
                self.decision = "refused"
                self.reason = error.code
            raise
        if self.mode in {"lost", "missing"}:
            if self.mode == "lost":
                self.decision = result["receipt"]["outcome"]
            raise TimeoutError("simulated reply loss")
        self.receipt = result["receipt"]
        self.decision = self.receipt["outcome"]
        return result

    def status(self, request):
        if self.mode in {"missing", "alternate"}:
            return {"operation": {"request": request}, "receipt": None}
        result = self.owner.status(request)
        self.receipt = result["receipt"]
        return result


def run_case(directory, domain, label, spec):
    mode, expected_decision, expected_states, expected_effects, expected_verified = spec
    context = {"service_epoch": EPOCH, "policy_version": POLICY}
    o1_trace = None
    if domain == "5G core":
        backend = CoreBackend()
        receipts = directory / "receipts"
        receipts.mkdir()
        adapter = ForwardingAdapter(backend, lambda: context, receipts)
        target, action, contract, arguments = RULE, "remove_exact_owned_drop", "cqr-exact-drop-v1", {}
    else:
        adapter = backend = O1Adapter(context)
        o1_trace = {
            "scope": "O1 management workflow simulation",
            "operation": {"rpc": "edit-config", "target_datastore": "running",
                          "resource": CELL, "administrativeState": "UNLOCKED"},
            "before": backend.read_configuration(),
        }
        target, action, contract = CELL, CELL_ACTION, CELL_CONTRACT
        arguments = {"administrativeState": "UNLOCKED"}

    owner_id = "fixture-core" if domain == "5G core" else "fixture-ran"
    target_binding = {"resource_id": target, "expected_version": backend.version}
    evidence = {"schema": "rrsa-demo-evidence-v1", "service_id": SERVICE,
                "service_epoch": EPOCH, "target": target_binding,
                "observer": "fixture-inventory", "signal": "degraded"}
    proposal = {"action": action, "arguments": arguments, "evidence_sha256": digest(evidence)}
    verification_profile = build_verification_contract(
        affected=["Affected service"], protected=["Protected service"],
        trusted_observers={OBSERVER}, max_age_ns=50,
        minimum_duration_ns=100, minimum_sent=20,
    )
    request = {
        "schema": "telco-operation-request-v1", "operation_id": "operation-1",
        "incident_id": "incident-1", "tenant_id": "fixture-tenant", "service_id": SERVICE,
        "service_epoch": EPOCH, "intent_version": "intent-1", "owner_id": owner_id,
        "action_id": action, "action_contract": contract, "target": target_binding,
        "arguments": arguments, "policy_version": POLICY, "build_sha256": BUILD,
        "authority_epoch": "authority-1", "permit_sha256": "0" * 64,
        "proposal_sha256": digest(proposal), "evidence_sha256": digest(evidence),
        "verification_contract_sha256": digest(verification_profile),
    }
    require(evidence["target"] == request["target"]
            and evidence["service_epoch"] == request["service_epoch"],
            "fixture_evidence_scope_mismatch")
    key = b"demo-only-issuer-owner-key-do-not-deploy"
    issuer = "fixture-policy-gate"
    request, token = issue(request, key, issuer=issuer, ttl_ns=60_000_000_000)

    if mode == "stale_epoch":
        context["service_epoch"] = "service-generation-2"
    elif mode == "target_replaced":
        # Service epoch stays fixed at EPOCH while ONLY the underlying target version changes.
        backend.version = digest({"rule": "replacement-v2"}) if domain == "5G core" else "fixture-rev-99"

    owner = OwningController(OperationJournal(directory / "owner.db", create=True), adapter,
                             key=key, issuer=issuer, owner_id=owner_id, policy_version=POLICY,
                             authority_epoch="authority-1", allowed_builds={BUILD},
                             action_contracts={action: contract})
    link = FixtureLink(owner, mode)
    journal_path = directory / "requester.db"
    executor = OperationExecutor(OperationJournal(journal_path, create=True), link)
    try:
        executor.dispatch(request, token)
    except LifecycleError as error:
        if mode not in REFUSED_PRECONDITION_CASES or error.code != "owner_precondition_changed":
            raise
    except TimeoutError:
        if mode not in TIMEOUT_CASES:
            raise
    if mode == "alternate":
        backend.unlock_cell()
    if o1_trace is not None:
        o1_trace["readback"] = {
            "rpc": "get-config", "source_datastore": "running",
            "result": backend.read_configuration(),
        }
        o1_trace["original_effect_attributed_by_readback"] = False
        o1_trace["alternate_writer_effects"] = int(mode == "alternate")
    op_id = request["operation_id"]
    states = [executor.journal.get(op_id)["state"]]
    if mode in TIMEOUT_CASES:
        reopened = OperationExecutor(OperationJournal(journal_path), link)
        states.append(reopened.reconcile(op_id)["state"])

    baseline = link.receipt["observed_wall_ns"] if link.receipt else time.time_ns()
    measurements = []
    target_ready = (backend.administrative_state == "UNLOCKED") if o1_trace else bool(backend.effects)
    for flow, delivered in (("Affected service", 20 if target_ready else 0),
                            ("Protected service", 12 if mode == "harm" else 20)):
        measurements.append({
            "id": flow, "observer": OBSERVER, "service_id": SERVICE, "service_epoch": EPOCH,
            "flow": flow, "start_wall_ns": baseline + 1, "end_wall_ns": baseline + 101,
            "sent": 20, "received": delivered, "send_errors": 0,
        })

    eval_max_age_ns = 120 if mode == "contract_mismatch" else verification_profile["max_age_ns"]
    verification = verify_service(
        requests=[request], receipts=[link.receipt] if link.receipt else [],
        measurements=measurements, service_id=SERVICE, service_epoch=EPOCH,
        affected=verification_profile["affected"], protected=verification_profile["protected"],
        trusted_observers=set(verification_profile["trusted_observers"]), now_ns=baseline + 102,
        max_age_ns=eval_max_age_ns,
        minimum_duration_ns=verification_profile["minimum_duration_ns"],
        minimum_sent=verification_profile["minimum_sent"],
    )
    observed = (link.decision, states, backend.effects, verification["verified"])
    expected = (expected_decision, expected_states, expected_effects, expected_verified)
    if observed != expected:
        raise RuntimeError(f"{domain} / {label}: expected {expected!r}, got {observed!r}")
    return {
        "domain": domain, "case": label, "owner_decision": link.decision,
        "refusal_reason": link.reason, "requester_states": states, "fixture_effects": backend.effects,
        "current_service_epoch": context["service_epoch"], "current_target_version": backend.version,
        "evidence": evidence, "proposal": proposal, "request": request, "permit": token,
        "receipt": link.receipt, "verification_profile": verification_profile,
        "measurements": measurements, "verification": verification, "o1": o1_trace, "case_passed": True,
    }


def check_readback_ambiguity(results):
    ran = {row["case"]: row for row in results if row["domain"] == O1_DOMAIN}
    applied = ran["Reply lost, no receipt"]
    alternate = ran[ALTERNATE_CASE]
    require(applied["o1"]["readback"] == alternate["o1"]["readback"]
            and applied["o1"]["readback"]["result"]["administrativeState"] == "UNLOCKED",
            "readback_results_must_match")
    require(applied["receipt"] is None and alternate["receipt"] is None
            and applied["fixture_effects"] == 1 and alternate["fixture_effects"] == 0
            and alternate["o1"]["alternate_writer_effects"] == 1,
            "readback_must_hide_distinct_histories")
    require([m["received"] for m in applied["measurements"]]
            == [m["received"] for m in alternate["measurements"]] == [20, 20]
            and not applied["verification"]["verified"] and not alternate["verification"]["verified"],
            "healthy_service_must_not_infer_attribution")
    return {"cases": [applied["case"], alternate["case"]], "passed": True}


def generate_showcase(output_dir: Path) -> dict:
    results = []
    with TemporaryDirectory(prefix="rrsa-") as root:
        for domain in ("5G core", O1_DOMAIN):
            cases = dict(CASES)
            if domain == O1_DOMAIN:
                cases[ALTERNATE_CASE] = ("alternate", "unknown", ["outcome_unknown", "outcome_unknown"], 0, False)
            for label, spec in cases.items():
                directory = Path(root) / str(len(results))
                directory.mkdir()
                results.append(run_case(directory, domain, label, spec))
    comparison = check_readback_ambiguity(results)
    payload = {"schema": "rrsa-demo-traces-v2", "runs": results, "readback_comparison": comparison}
    trace = json.dumps(payload, indent=2)
    template = Path(__file__).with_name("viewer.html").read_text(encoding="utf-8")
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "RRSA-Demo.html").write_text(
        template.replace("__TRACE_DATA__", trace.replace("<", r"\u003c")), encoding="utf-8",
    )
    (output_dir / "RRSA-Traces.json").write_text(trace + "\n", encoding="utf-8")
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("demo-output"))
    args = parser.parse_args()
    payload = generate_showcase(args.output)
    for row in payload["runs"]:
        print(f"PASS  {row['domain']:14}  {row['case']}")
    print("PASS  O-RAN O1 read-back cannot distinguish the two write histories")
    print(f"Wrote {args.output / 'RRSA-Demo.html'}")


if __name__ == "__main__":
    main()
