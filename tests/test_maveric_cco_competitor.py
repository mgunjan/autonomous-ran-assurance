"""Tests for MAVERIC CCO Competitor rApp and CCO-vs-ES O1 race scenarios."""
from __future__ import annotations

import io
import json
import math
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from e3_o1_bridge import _E3InProcessO1Server  # noqa: E402
from maveric_cco_competitor import (  # noqa: E402
    MAVERIC_CCO_AVAILABLE,
    CcoTiltProposal,
    MavericCcoCompetitor,
    format_markdown_summary,
    main as cco_cli_main,
    run_cco_vs_es_race,
)
from maveric_o1_bridge import (  # noqa: E402
    InProcessNetconfSession,
    build_get_config_rpc,
    discover_o1_netconfd_bin,
    paramiko,
    parse_cells_from_xml,
)
from maveric_rf_twin import (  # noqa: E402
    MavericRfTwin,
    MavericSouthboundServer,
    parse_tilt_deg,
)


class TestMavericCcoCompetitorUnit(unittest.TestCase):
    def test_propose_tilt_change_and_apply_via_o1_in_process(self) -> None:
        twin = MavericRfTwin(prefer_builtin=True)
        base_eval = twin.evaluate()

        competitor = MavericCcoCompetitor(twin=twin, prefer_builtin=True)
        self.assertEqual(competitor.engine_backend, "builtin-cco-fallback")

        base_score = competitor.score_rf_evaluation(base_eval)
        proposal = competitor.propose_tilt_change(base_eval, "cell-1")
        self.assertIsInstance(proposal, CcoTiltProposal)
        self.assertEqual(proposal.cell_id, "cell-1")
        self.assertEqual(proposal.old_tilt_deg, 6.0)
        self.assertNotEqual(proposal.new_tilt_deg, proposal.old_tilt_deg)
        self.assertGreaterEqual(proposal.new_tilt_deg, 0.0)
        self.assertLessEqual(proposal.new_tilt_deg, 25.0)
        self.assertTrue(proposal.rrm_policy_id.startswith("cco-tilt="))
        self.assertEqual(parse_tilt_deg(proposal.rrm_policy_id), proposal.new_tilt_deg)
        self.assertEqual(proposal.engine_backend, "builtin-cco-fallback")
        self.assertGreater(proposal.objective_score, base_score)
        self.assertIn("cell-1", proposal.rationale)

        # Dict input (from RfEvaluation.to_dict()) should yield identical proposal
        proposal_from_dict = competitor.propose_tilt_change(base_eval.to_dict(), "cell-1")
        self.assertEqual(proposal_from_dict.new_tilt_deg, proposal.new_tilt_deg)
        self.assertEqual(proposal_from_dict.rrm_policy_id, proposal.rrm_policy_id)

        with self.assertRaises(ValueError):
            competitor.propose_tilt_change(base_eval, "cell-unknown")

        # Apply via O1 over InProcessNetconfSession backed by real AF_UNIX southbound
        with tempfile.TemporaryDirectory(prefix="cco_o1_unit_") as tmp:
            sock_path = Path(tmp) / "sb.sock"
            with MavericSouthboundServer(sock_path, twin=twin):
                srv = _E3InProcessO1Server(sock_path)
                sess = InProcessNetconfSession(srv, "rapp_cco")
                res = competitor.apply_via_o1(
                    sess,
                    proposal,
                    tx_id="tx-cco-unit-1",
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["rrm_policy_id"], proposal.rrm_policy_id)
                self.assertEqual(res["tx_id"], "tx-cco-unit-1")
                cells = parse_cells_from_xml(
                    sess.rpc(build_get_config_rpc("get-1", with_provenance=True))
                )
                self.assertEqual(cells["cell-1"]["rrmPolicyId"], proposal.rrm_policy_id)
                self.assertEqual(
                    cells["cell-1"]["provenance"]["rrmPolicyId"]["tx-id"],
                    "tx-cco-unit-1",
                )

    def test_dynamic_cco_engine_detection_and_dispatch(self) -> None:
        recorded_calls: list[dict] = []

        class FakeCcoMetric:
            PIXEL = "pixel"
            CELL = "cell"

        class FakeCcoEngine:
            @staticmethod
            def rf_to_coverage_dataframe(
                rf_dataframe,
                id_field="cell_id",
                loc_x_field="loc_x",
                loc_y_field="loc_y",
                rx_dbm_field="rsrp_dbm",
                sinr_db_field="sinr_db",
                lambda_=0.5,
                weak_coverage_threshold=-100,
                over_coverage_threshold=0,
                growth_rate=1,
            ):
                rows = rf_dataframe["rows"]
                utils = [
                    lambda_ * 1000.0 * math.tanh(0.05 * (r[rx_dbm_field] - weak_coverage_threshold))
                    + (1.0 - lambda_) * 1000.0 * math.tanh(0.05 * (r[sinr_db_field] - over_coverage_threshold))
                    for r in rows
                ]
                recorded_calls.append({"fn": "rf_to_coverage_dataframe", "count": len(rows)})
                return {"rows": rows, "utils": utils, "id_field": id_field}

            @staticmethod
            def get_cco_objective_value(
                coverage_dataframe,
                active_ids_list=None,
                id_field="cell_id",
                cco_metric=FakeCcoMetric.PIXEL,
                traffic_model_df=None,
            ):
                recorded_calls.append(
                    {
                        "fn": "get_cco_objective_value",
                        "active_ids_count": len(active_ids_list or []),
                        "cco_metric": cco_metric,
                    }
                )
                utils = coverage_dataframe["utils"]
                return sum(utils) / len(utils)

        fake_pd = types.ModuleType("pandas")
        fake_pd.DataFrame = lambda rows: {"rows": rows}  # type: ignore[attr-defined]

        fake_cco_mod = types.ModuleType("apps.coverage_capacity_optimization.cco_engine")
        fake_cco_mod.CcoEngine = FakeCcoEngine  # type: ignore[attr-defined]
        fake_cco_mod.CcoMetric = FakeCcoMetric  # type: ignore[attr-defined]

        fake_modules = {
            "pandas": fake_pd,
            "apps": types.ModuleType("apps"),
            "apps.coverage_capacity_optimization": types.ModuleType("apps.coverage_capacity_optimization"),
            "apps.coverage_capacity_optimization.cco_engine": fake_cco_mod,
        }
        with mock.patch.dict(sys.modules, fake_modules):
            twin = MavericRfTwin(prefer_builtin=True)
            competitor = MavericCcoCompetitor(twin=twin, prefer_builtin=False)
            self.assertEqual(competitor.engine_backend, "maveric-cco-engine")
            proposal = competitor.propose_tilt_change(twin.evaluate(), "cell-1")
            self.assertEqual(proposal.engine_backend, "maveric-cco-engine")
            self.assertEqual(proposal.rrm_policy_id, "cco-tilt=7")
            self.assertTrue(any(c["fn"] == "rf_to_coverage_dataframe" for c in recorded_calls))
            self.assertTrue(any(c["fn"] == "get_cco_objective_value" for c in recorded_calls))


class TestCcoVsEsRaceScenarios(unittest.TestCase):
    def _assert_race_report(self, report: dict, *, expected_mode: str) -> None:
        self.assertEqual(report["schema"], "maveric-cco-vs-es-race-v1")
        self.assertEqual(report["transport_mode"], expected_mode)
        by_id = {s["id"]: s for s in report["scenarios"]}
        self.assertEqual(set(by_id), {"CCO-RACE-H2", "CCO-IF-MATCH", "CCO-WG2-LEASE"})

        # 1. Baseline S1 misattribution vs M4b RFC 6470 session-id replay
        h2 = by_id["CCO-RACE-H2"]
        self.assertTrue(h2["cco_proposal"]["rrm_policy_id"].startswith("cco-tilt="))
        self.assertEqual(h2["q1_state"], "UNLOCKED")
        self.assertEqual(h2["q1_rrm_policy_id"], h2["cco_proposal"]["rrm_policy_id"])
        self.assertEqual(h2["s1_naive_verdict"], "WRONG_CREDIT")
        self.assertEqual(h2["q2_m4b_verdict"], "NOT_MINE")
        self.assertEqual(h2["actual_writer"], "rapp_cco")
        self.assertEqual(h2["actual_session_id"], h2["cco_session_id"])
        self.assertNotEqual(h2["actual_session_id"], h2["expected_es_session_id"])
        self.assertEqual(h2["q3_verdict"], "SERVICE_OK")
        self.assertTrue(h2["cqr_verified"])
        self.assertEqual(h2["decision"], "NOT_MINE_DO_NOT_CREDIT")

        # 2. If-Match CAS prevents stale ES overwrite
        cas = by_id["CCO-IF-MATCH"]
        self.assertEqual(cas["winner"], "rapp_cco")
        self.assertEqual(cas["loser"], "rapp_es")
        self.assertTrue(cas["loser_rejected_pre_commit"])
        self.assertEqual(cas["loser_error_app_tag"], "txid-mismatch")
        self.assertEqual(cas["final_rrm_policy_id"], cas["cco_proposal"]["rrm_policy_id"])
        self.assertFalse(cas["silent_clobber"])
        self.assertEqual(cas["q3_verdict"], "SERVICE_OK")
        self.assertTrue(cas["cqr_verified"])
        self.assertEqual(cas["decision"], "STALE_WRITE_REJECTED_PRE_COMMIT")

        # 3. WG2 priority lease blocks lower-priority ES clobber
        lease = by_id["CCO-WG2-LEASE"]
        self.assertEqual(lease["lease_holder"], "rapp_cco")
        self.assertEqual(lease["lease_priority"], 80)
        self.assertEqual(lease["es_priority"], 20)
        self.assertTrue(lease["es_rejected_pre_commit"])
        self.assertEqual(lease["error_app_tag"], "lease-priority-conflict")
        self.assertEqual(lease["final_rrm_policy_id"], lease["cco_proposal"]["rrm_policy_id"])
        self.assertFalse(lease["silent_clobber"])
        self.assertEqual(lease["q3_verdict"], "SERVICE_OK")
        self.assertTrue(lease["cqr_verified"])
        self.assertEqual(lease["decision"], "LEASE_PROTECTED_PRE_COMMIT")

        md = format_markdown_summary(report)
        self.assertIn("MAVERIC CCO Competitor vs Energy-Saving rApp Race", md)
        self.assertIn("txid-mismatch", md)
        self.assertIn("lease-priority-conflict", md)

    def test_cco_vs_es_race_in_process_and_cli(self) -> None:
        report = run_cco_vs_es_race(
            mode="in-process",
            prefer_builtin_rf=True,
            prefer_builtin_cco=True,
        )
        self._assert_race_report(report, expected_mode="in-process")

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cco_cli_main(["--mode", "in-process", "--json"])
        self.assertEqual(rc, 0)
        cli_report = json.loads(buf.getvalue())
        self._assert_race_report(cli_report, expected_mode="in-process")

    @unittest.skipUnless(
        discover_o1_netconfd_bin() is not None and paramiko is not None,
        "Requires o1-netconfd-rs binary and paramiko for live SSH2 NETCONF test",
    )
    def test_cco_vs_es_race_live_ssh2_against_o1_netconfd_rs(self) -> None:
        report = run_cco_vs_es_race(
            mode="live-ssh",
            prefer_builtin_rf=True,
            prefer_builtin_cco=True,
        )
        self._assert_race_report(report, expected_mode="live-ssh")

    @unittest.skipUnless(
        MAVERIC_CCO_AVAILABLE,
        "Requires MAVERIC apps.coverage_capacity_optimization.cco_engine (MAVERIC Docker container)",
    )
    def test_real_maveric_cco_engine_integration(self) -> None:
        twin = MavericRfTwin(prefer_builtin=False)
        competitor = MavericCcoCompetitor(twin=twin, prefer_builtin=False)
        self.assertEqual(competitor.engine_backend, "maveric-cco-engine")

        base_eval = twin.evaluate()
        proposal = competitor.propose_tilt_change(base_eval, "cell-1")
        self.assertEqual(proposal.engine_backend, "maveric-cco-engine")
        self.assertEqual(proposal.cell_id, "cell-1")
        self.assertTrue(proposal.rrm_policy_id.startswith("cco-tilt="))
        self.assertGreater(proposal.objective_score, competitor.score_rf_evaluation(base_eval))

        # Verify mathematical parity between real CcoEngine and builtin fallback
        fallback = MavericCcoCompetitor(twin=twin, prefer_builtin=True)
        fb_proposal = fallback.propose_tilt_change(base_eval, "cell-1")
        self.assertEqual(proposal.new_tilt_deg, fb_proposal.new_tilt_deg)
        self.assertAlmostEqual(proposal.objective_score, fb_proposal.objective_score, places=3)


if __name__ == "__main__":
    unittest.main()
