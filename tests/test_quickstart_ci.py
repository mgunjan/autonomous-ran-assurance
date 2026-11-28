"""Pull-request CI checks for both CQR quick-start commands, contract binding,
epoch-independent target replacement, and published HTML semantic parity."""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RRSA_DIR = ROOT / "cqr-cross-layer-demo" / "rrsa-demo"
sys.path.insert(0, str(RRSA_DIR))

import rrsa_demo  # noqa: E402
from agent.lifecycle import digest  # noqa: E402
from agent.service_verification import build_verification_contract, verify_service  # noqa: E402


def _extract_embedded_traces(html_text: str) -> dict:
    m = re.search(r'<script type="application/json" id="results">(.*?)</script>', html_text, re.DOTALL)
    if not m:
        raise ValueError("Missing <script id='results'> JSON payload in RRSA-Demo.html")
    return json.loads(m.group(1).replace(r"\u003c", "<"))


def _semantic_projection(payload: dict) -> dict:
    """Project deterministic semantics, stripping variable wall-clock timestamps and nonces."""
    rows = []
    for r in payload["runs"]:
        rows.append({
            "domain": r["domain"],
            "case": r["case"],
            "owner_decision": r["owner_decision"],
            "refusal_reason": r["refusal_reason"],
            "requester_states": r["requester_states"],
            "fixture_effects": r["fixture_effects"],
            "current_service_epoch": r["current_service_epoch"],
            "verified": r["verification"]["verified"],
            "closure": r["verification"]["closure"],
            "reasons": r["verification"]["reasons"],
            "o1_readback": r["o1"]["readback"] if r["o1"] else None,
        })
    return {
        "schema": payload["schema"],
        "runs": rows,
        "readback_comparison": payload["readback_comparison"],
    }


class TestCqrQuickstartAndAuditIssues(unittest.TestCase):
    def test_both_documented_quickstart_commands_and_published_html_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cqr_ci_") as tmp:
            out_dir = Path(tmp)
            subprocess.run(
                [sys.executable, str(RRSA_DIR / "rrsa_demo.py"), "--output", str(out_dir)],
                check=True,
                capture_output=True,
                text=True,
            )
            probe_out = out_dir / "NETCONF-Transcripts.json"
            subprocess.run(
                [sys.executable, str(ROOT / "cqr-cross-layer-demo" / "netconf_probe.py"), "--output", str(probe_out)],
                check=True,
                capture_output=True,
                text=True,
            )

            traces = json.loads((out_dir / "RRSA-Traces.json").read_text(encoding="utf-8"))
            self.assertEqual(len(traces["runs"]), 15)  # 7 Core + 8 O1 cases
            self.assertTrue(traces["readback_comparison"]["passed"])

            published_html = (ROOT / "cqr-cross-layer-demo" / "RRSA-Demo.html").read_text(encoding="utf-8")
            generated_html = (out_dir / "RRSA-Demo.html").read_text(encoding="utf-8")
            self.assertEqual(
                _semantic_projection(_extract_embedded_traces(generated_html)),
                _semantic_projection(_extract_embedded_traces(published_html)),
            )

            netconf_data = json.loads(probe_out.read_text(encoding="utf-8"))
            self.assertTrue(netconf_data["client_view_matches"])
            self.assertEqual([r["case"] for r in netconf_data["runs"]], ["acknowledged", "lost", "alternate"])

    def test_issue_1_target_replacement_independent_of_service_epoch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cqr_i1_") as tmp:
            payload = rrsa_demo.generate_showcase(Path(tmp))
            by_key = {(r["domain"], r["case"]): r for r in payload["runs"]}

            for domain in ("5G core", rrsa_demo.O1_DOMAIN):
                steady = by_key[(domain, "Verified recovery")]
                epoch_changed = by_key[(domain, "Service epoch advanced")]
                target_replaced = by_key[(domain, "Target replaced")]

                # Control succeeds
                self.assertEqual(steady["owner_decision"], "applied")
                self.assertEqual(steady["fixture_effects"], 1)

                # Epoch change: epoch advances, target version stays at initial expected_version
                self.assertNotEqual(epoch_changed["current_service_epoch"], rrsa_demo.EPOCH)
                self.assertEqual(
                    epoch_changed["current_target_version"],
                    epoch_changed["request"]["target"]["expected_version"],
                )
                self.assertEqual(epoch_changed["owner_decision"], "refused")
                self.assertEqual(epoch_changed["fixture_effects"], 0)

                # Target replaced: service_epoch stays fixed, ONLY target version changes
                self.assertEqual(target_replaced["current_service_epoch"], rrsa_demo.EPOCH)
                self.assertNotEqual(
                    target_replaced["current_target_version"],
                    target_replaced["request"]["target"]["expected_version"],
                )
                self.assertEqual(target_replaced["owner_decision"], "refused")
                self.assertEqual(target_replaced["fixture_effects"], 0)
                self.assertFalse(target_replaced["verification"]["verified"])

    def test_issue_2_verification_policy_bound_to_operation_digest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cqr_i2_") as tmp:
            steady = rrsa_demo.run_case(Path(tmp), "5G core", "Verified recovery", rrsa_demo.CASES["Verified recovery"])
            self.assertTrue(steady["verification"]["verified"])
            self.assertEqual(steady["verification"]["closure"], "eligible_for_handoff")

            req = steady["request"]
            rcpt = steady["receipt"]
            meas = steady["measurements"]
            prof = steady["verification_profile"]
            base_ns = rcpt["observed_wall_ns"]

            # Altering timing threshold (`minimum_duration_ns`) without updating request digest MUST refuse handoff
            drifted = verify_service(
                requests=[req], receipts=[rcpt], measurements=meas,
                service_id=rrsa_demo.SERVICE, service_epoch=rrsa_demo.EPOCH,
                affected=prof["affected"], protected=prof["protected"],
                trusted_observers=set(prof["trusted_observers"]),
                now_ns=base_ns + 102, max_age_ns=prof["max_age_ns"],
                minimum_duration_ns=prof["minimum_duration_ns"] - 10,
                minimum_sent=prof["minimum_sent"],
            )
            self.assertFalse(drifted["verified"])
            self.assertEqual(drifted["closure"], "unresolved")
            self.assertIn("verification_contract_mismatch:operation-1", drifted["reasons"])

            # Altering trusted observer inventory MUST also mismatch contract digest
            extra_obs = verify_service(
                requests=[req], receipts=[rcpt], measurements=meas,
                service_id=rrsa_demo.SERVICE, service_epoch=rrsa_demo.EPOCH,
                affected=prof["affected"], protected=prof["protected"],
                trusted_observers={rrsa_demo.OBSERVER, "rogue-extra-observer"},
                now_ns=base_ns + 102, max_age_ns=prof["max_age_ns"],
                minimum_duration_ns=prof["minimum_duration_ns"],
                minimum_sent=prof["minimum_sent"],
            )
            self.assertFalse(extra_obs["verified"])
            self.assertIn("verification_contract_mismatch:operation-1", extra_obs["reasons"])

    def test_issue_4_failing_scenario_expectation_raises(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cqr_fail_") as tmp:
            bad_spec = ("steady", "applied", ["applied"], 1, False)  # deliberately wrong expected_verified
            with self.assertRaises(RuntimeError):
                rrsa_demo.run_case(Path(tmp), "5G core", "Deliberate mismatch", bad_spec)


if __name__ == "__main__":
    unittest.main()
