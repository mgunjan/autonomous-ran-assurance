"""Tests for Track 2: MAVERIC RF Digital Twin, AF_UNIX southbound bus, and 4 O1 closed-loop scenarios."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from maveric_o1_bridge import (  # noqa: E402
    O1Testbed,
    discover_o1_netconfd_bin,
    format_markdown_summary,
    paramiko,
    run_scenarios,
)
from maveric_rf_twin import (  # noqa: E402
    MavericRfTwin,
    MavericSouthboundServer,
    default_cells,
    parse_tilt_deg,
)


def _unix_ndjson_rpc(sock_path: Path, payload: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(str(sock_path))
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = bytearray()
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                return json.loads(bytes(buf).splitlines()[0].decode("utf-8"))
    raise AssertionError("No NDJSON reply received from MavericSouthboundServer")


class TestMavericRfTwinAndSouthbound(unittest.TestCase):
    def test_builtin_3gpp_rf_model_cell2_es_vs_cell1_collapse(self) -> None:
        twin = MavericRfTwin(prefer_builtin=True)
        self.assertEqual(twin.backend, "builtin-3gpp-rf")
        self.assertEqual(len(twin.ues), 30)
        self.assertEqual(len(twin.base_cells), 3)

        base = twin.evaluate()
        self.assertTrue(base.coverage_sla_ok)
        self.assertEqual(base.weak_coverage_pct, 0.0)
        self.assertEqual(base.cells["cell-1"].availability_status, "IN_SERVICE")

        # Energy-saving lock on low-load cell-2 preserves coverage SLA
        cells_c2 = default_cells()
        cells_c2["cell-2"] = cells_c2["cell-2"].with_update(
            admin_state="LOCKED", rrm_policy_id="es-sleep-tilt=10"
        )
        ev_c2 = twin.evaluate(cells_c2)
        self.assertTrue(ev_c2.coverage_sla_ok)
        self.assertLessEqual(ev_c2.weak_coverage_pct, 15.0)
        self.assertEqual(ev_c2.cells["cell-2"].operational_state, "DISABLED")
        self.assertEqual(ev_c2.cells["cell-2"].availability_status, "OFF_LINE")
        self.assertEqual(ev_c2.cells["cell-3"].availability_status, "IN_SERVICE")

        # Locking high-load macro cell-1 triggers RF coverage SLA breach
        cells_c1 = default_cells()
        cells_c1["cell-1"] = cells_c1["cell-1"].with_update(
            admin_state="LOCKED", rrm_policy_id="es-aggressive-sleep"
        )
        ev_c1 = twin.evaluate(cells_c1)
        self.assertFalse(ev_c1.coverage_sla_ok)
        self.assertGreater(ev_c1.weak_coverage_pct, 15.0)
        self.assertEqual(ev_c1.cells["cell-1"].operational_state, "DISABLED")
        self.assertEqual(ev_c1.cells["cell-1"].availability_status, "FAILED")
        self.assertEqual(ev_c1.cells["cell-3"].availability_status, "DEGRADED")

        # Tilt extraction from rrmPolicyId
        self.assertEqual(parse_tilt_deg("mro-tilt=11.5"), 11.5)
        self.assertEqual(parse_tilt_deg("no-tilt-specified", default=6.0), 6.0)

    def test_dynamic_radp_import_detection(self) -> None:
        fake_cell_sel = types.ModuleType("radp.digital_twin.utils.cell_selection")
        fake_cell_sel.perform_attachment = lambda df: df  # type: ignore[attr-defined]
        fake_cco = types.ModuleType("apps.coverage_capacity_optimization.cco_engine")
        fake_cco.CcoEngine = object  # type: ignore[attr-defined]
        fake_bayes = types.ModuleType("radp.digital_twin.rf.bayesian.bayesian_engine")
        fake_bayes.BayesianDigitalTwin = object  # type: ignore[attr-defined]

        fake_modules = {
            "radp": types.ModuleType("radp"),
            "radp.digital_twin": types.ModuleType("radp.digital_twin"),
            "radp.digital_twin.utils": types.ModuleType("radp.digital_twin.utils"),
            "radp.digital_twin.utils.cell_selection": fake_cell_sel,
            "radp.digital_twin.rf": types.ModuleType("radp.digital_twin.rf"),
            "radp.digital_twin.rf.bayesian": types.ModuleType("radp.digital_twin.rf.bayesian"),
            "radp.digital_twin.rf.bayesian.bayesian_engine": fake_bayes,
            "apps": types.ModuleType("apps"),
            "apps.coverage_capacity_optimization": types.ModuleType("apps.coverage_capacity_optimization"),
            "apps.coverage_capacity_optimization.cco_engine": fake_cco,
        }
        with mock.patch.dict(sys.modules, fake_modules):
            twin = MavericRfTwin()
            self.assertEqual(twin.backend, "maveric-radp")

    def test_af_unix_southbound_validate_apply_abort_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maveric_sb_") as tmp:
            sock_path = Path(tmp) / "sb.sock"
            with MavericSouthboundServer(sock_path, twin=MavericRfTwin(prefer_builtin=True)) as srv:
                # 1. Invalid tilt rejected in Phase 1 validate -> abort recorded
                bad_req = {
                    "tx_id": "tx-bad-tilt",
                    "commit_seq": 1,
                    "writer_principal": "rapp_es",
                    "session_id": 10,
                    "writer_origin": "smo-rapp",
                    "changes": [
                        {
                            "kind": "NRCellDU",
                            "id": "cell-2",
                            "target_path": "/demo-nrcelldu:managed-element/NRCellDU[id='cell-2']",
                            "administrative_state": "UNLOCKED",
                            "rrm_policy_id": "bad-tilt=42",
                        }
                    ],
                }
                v_bad = _unix_ndjson_rpc(sock_path, {"phase": "validate", "request": bad_req})
                self.assertFalse(v_bad["ok"])
                self.assertIn("42.0", v_bad["error"])

                ab = _unix_ndjson_rpc(
                    sock_path,
                    {"phase": "abort", "tx_id": "tx-bad-tilt", "reason": v_bad["error"]},
                )
                self.assertTrue(ab["ok"])
                self.assertEqual(srv.aborted_txs[-1][0], "tx-bad-tilt")

                # 2. Valid cell-2 ES sleep -> validate + apply returns wire OperationalStateEntry + SlicePmMetrics
                ok_req = {
                    "tx_id": "tx-es-c2",
                    "commit_seq": 2,
                    "writer_principal": "rapp_es",
                    "session_id": 10,
                    "writer_origin": "smo-rapp",
                    "changes": [
                        {
                            "kind": "NRCellDU",
                            "id": "cell-2",
                            "target_path": "/demo-nrcelldu:managed-element/NRCellDU[id='cell-2']",
                            "administrative_state": "LOCKED",
                            "rrm_policy_id": "es-sleep-tilt=10",
                        }
                    ],
                }
                self.assertTrue(_unix_ndjson_rpc(sock_path, {"phase": "validate", "request": ok_req})["ok"])
                applied = _unix_ndjson_rpc(sock_path, {"phase": "apply", "request": ok_req})
                self.assertTrue(applied["ok"])
                by_id = {e["id"]: e for e in applied["operational"]}
                self.assertEqual(by_id["cell-2"]["operational_state"], "DISABLED")
                self.assertEqual(by_id["cell-2"]["availability_status"], "OFF_LINE")
                self.assertEqual(by_id["cell-3"]["availability_status"], "IN_SERVICE")
                sl0 = by_id["cell-3"]["slices"][0]
                self.assertIsInstance(sl0["dl_thp_mbps"], str)
                self.assertIsInstance(sl0["ul_thp_mbps"], str)
                self.assertIsInstance(sl0["ran_latency_ms"], str)
                self.assertIsInstance(sl0["prb_used_pct"], int)
                self.assertIsInstance(sl0["active_ues"], int)


class TestClosedLoopScenarios(unittest.TestCase):
    def _assert_report(self, report: dict) -> None:
        self.assertEqual(report["schema"], "maveric-o1-closed-loop-v1")
        by_id = {s["id"]: s for s in report["scenarios"]}
        self.assertEqual(set(by_id), {"H1", "H2", "#27", "T4"})

        # 1. H1 Lost Reply + Healthy RF (cell-2)
        h1 = by_id["H1"]
        self.assertEqual(h1["q1_state"], "LOCKED")
        self.assertEqual(h1["q2_m4b_verdict"], "MINE")
        self.assertEqual(h1["q2_replayed_tx_id"], "tx-h1-es-c2")
        self.assertEqual(h1["q3_verdict"], "SERVICE_OK")
        self.assertEqual(h1["decision"], "ACCEPT")

        # 2. H2 Competing rapp_lb Override (cell-1)
        h2 = by_id["H2"]
        self.assertEqual(h2["q1_state"], "UNLOCKED")
        self.assertEqual(h2["s1_naive_verdict"], "WRONG_CREDIT")
        self.assertEqual(h2["q2_m4b_verdict"], "NOT_MINE")
        self.assertEqual(h2["actual_writer"], "rapp_lb")
        self.assertEqual(h2["decision"], "NOT_MINE_DO_NOT_CREDIT")

        # 3. #27 If-Match Pre-Commit Race (cell-1)
        r27 = by_id["#27"]
        self.assertEqual(r27["winner"], "rapp_lb")
        self.assertEqual(r27["loser"], "rapp_es")
        self.assertEqual(r27["loser_error_app_tag"], "txid-mismatch")
        self.assertEqual(r27["final_rrm_policy_id"], "lb-opt-tilt=5")
        self.assertFalse(r27["silent_clobber"])

        # 4. T4 / Q3 RF Coverage Violation (cell-1)
        t4 = by_id["T4"]
        self.assertEqual(t4["q1_state"], "LOCKED")
        self.assertEqual(t4["q2_m4b_verdict"], "MINE")
        self.assertEqual(t4["q3_verdict"], "Q3_FAILED")
        self.assertFalse(t4["cqr_verified"])
        self.assertEqual(t4["breach_cell_1_op_state"], "DISABLED")
        self.assertEqual(t4["breach_cell_1_avail"], "FAILED")
        self.assertGreater(t4["breach_weak_coverage_pct"], 15.0)
        self.assertEqual(t4["decision"], "ROLLBACK/ESCALATE")
        self.assertEqual(t4["post_rollback_q3"], "SERVICE_OK")

        md = format_markdown_summary(report)
        self.assertIn("MAVERIC RF Digital Twin", md)
        self.assertIn("ROLLBACK/ESCALATE", md)

    def test_four_scenarios_in_process_with_af_unix_southbound(self) -> None:
        with O1Testbed(mode="in-process", prefer_builtin_rf=True) as tb:
            self.assertEqual(tb.active_mode, "in-process")
            report = run_scenarios(tb)
            self._assert_report(report)

    @unittest.skipUnless(
        discover_o1_netconfd_bin() is not None and paramiko is not None,
        "Requires o1-netconfd-rs binary and paramiko for live SSH2 NETCONF test",
    )
    def test_four_scenarios_live_ssh2_against_o1_netconfd_rs(self) -> None:
        with O1Testbed(mode="live-ssh", prefer_builtin_rf=True) as tb:
            self.assertEqual(tb.active_mode, "live-ssh")
            report = run_scenarios(tb)
            self._assert_report(report)


if __name__ == "__main__":
    unittest.main()
