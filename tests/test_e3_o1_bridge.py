"""Tests for E3 (dApp) + O1 (rApp) cross-interface bridge (wineslab/libe3 + o1-netconfd-rs)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from e3_o1_bridge import (  # noqa: E402
    E3Agent,
    E3ControlAck,
    E3DAppControlAction,
    E3IndicationMessage,
    E3O1Testbed,
    E3Role,
    JsonEncoder,
    build_e3_edit_config_rpc,
    extract_prb_mask_from_policy,
    format_markdown_summary,
    format_prb_mask,
    main as e3_cli_main,
    merge_prb_blanking_mask,
    run_e3_o1_scenarios,
)
from maveric_o1_bridge import (  # noqa: E402
    discover_o1_netconfd_bin,
    paramiko,
    parse_rpc_error,
)


class TestE3apJsonPosixAndHelpers(unittest.TestCase):
    def test_e3ap_json_encoder_roundtrip_and_dynamic_libe3_detection(self) -> None:
        raw = JsonEncoder.encode("E3SetupRequest", {"dappId": "dapp-1", "ranFunctions": [1, 2]})
        pdu_type, payload = JsonEncoder.decode(raw)
        self.assertEqual(pdu_type, "E3SetupRequest")
        self.assertEqual(payload["dappId"], "dapp-1")
        self.assertEqual(payload["ranFunctions"], [1, 2])

        fake_libe3 = types.ModuleType("libe3py")
        fake_libe3.E3Agent = object  # type: ignore[attr-defined]
        fake_libe3.PosixConnector = object  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"libe3py": fake_libe3}):
            with tempfile.TemporaryDirectory(prefix="e3_detect_") as tmp:
                agent = E3Agent(role=E3Role.DAPP, ipc_path=Path(tmp) / "e3.sock")
                self.assertEqual(agent.backend, "wineslab-libe3")

    def test_af_unix_setup_subscribe_indication_control_roundtrip(self) -> None:
        received: list[E3DAppControlAction] = []

        def on_control(action: E3DAppControlAction) -> E3ControlAck:
            received.append(action)
            return E3ControlAck(
                accepted=True,
                cell_id=action.cell_id,
                action_type=action.action_type,
                o1_tx_id=action.tx_id,
                state={"administrativeState": action.action_data.get("administrativeState")},
            )

        with tempfile.TemporaryDirectory(prefix="e3_posix_") as tmp:
            sock_path = Path(tmp) / "e3_ran.sock"
            with E3Agent(
                role=E3Role.RAN,
                ipc_path=sock_path,
                agent_id="e3-ran-test",
                ran_functions=(1, 2),
                control_handler=on_control,
                prefer_builtin=True,
            ) as ran:
                self.assertEqual(ran.backend, "builtin-e3ap-posix-json")
                with E3Agent(
                    role=E3Role.DAPP,
                    ipc_path=sock_path,
                    agent_id="e3-sensing-dapp",
                    prefer_builtin=True,
                ) as dapp:
                    setup = dapp.setup(ran_functions=(1, 2), tx_id="tx-setup")
                    self.assertTrue(setup.accepted)
                    self.assertEqual(setup.ran_id, "e3-ran-test")
                    self.assertEqual(setup.supported_ran_functions, (1, 2))

                    sub = dapp.subscribe(ran_function_id=1, cell_ids=("cell-1",), periodicity_ms=5)
                    self.assertTrue(sub.accepted)
                    self.assertEqual(sub.ran_function_id, 1)

                    sent_count = ran.emit_indication(
                        E3IndicationMessage(
                            subscription_id=sub.subscription_id,
                            ran_function_id=1,
                            cell_id="cell-1",
                            timestamp_ns=time.time_ns(),
                            indication_data={"rsrpDbm": -78.5, "radarPulse": True},
                        )
                    )
                    self.assertEqual(sent_count, 1)

                    ind = dapp.recv_indication(timeout_s=2.0)
                    self.assertEqual(ind.cell_id, "cell-1")
                    self.assertTrue(ind.indication_data["radarPulse"])

                    ack = dapp.send_control_action(
                        E3DAppControlAction(
                            dapp_id="e3-sensing-dapp",
                            ran_function_id=2,
                            cell_id="cell-1",
                            action_type="SET_ADMIN_STATE",
                            action_data={"administrativeState": "UNLOCKED"},
                            tx_id="tx-e3-ctrl-1",
                            priority=90,
                        )
                    )
                    self.assertTrue(ack.accepted)
                    self.assertEqual(ack.o1_tx_id, "tx-e3-ctrl-1")
                    self.assertEqual(ack.state["administrativeState"], "UNLOCKED")
                    self.assertEqual(len(received), 1)
                    self.assertEqual(received[0].priority, 90)

    def test_monotonic_widening_only_prb_blanking_union(self) -> None:
        # 0x00FF -> 0x03FF (widening superset allowed)
        widen = merge_prb_blanking_mask(0x00FF, 0x03FF)
        self.assertTrue(widen.accepted)
        self.assertEqual(widen.effective_mask, 0x03FF)
        self.assertIsNone(widen.error_code)

        # Idempotent same mask allowed
        same = merge_prb_blanking_mask("0x03FF", "0x03FF")
        self.assertTrue(same.accepted)
        self.assertEqual(same.effective_mask, 0x03FF)

        # 0x03FF -> 0x000F (narrowing drops bits -> rejected)
        narrow = merge_prb_blanking_mask(0x03FF, 0x000F)
        self.assertFalse(narrow.accepted)
        self.assertEqual(narrow.error_code, "MASK_NARROW_REJECTED")
        self.assertEqual(narrow.effective_mask, 0x03FF)
        self.assertIn("MASK_NARROW_REJECTED", narrow.reason or "")

        # Disjoint mask that drops protected bits -> rejected
        disjoint = merge_prb_blanking_mask(0x00FF, 0x0F00)
        self.assertFalse(disjoint.accepted)
        self.assertEqual(disjoint.error_code, "MASK_NARROW_REJECTED")

        # Policy extraction & formatting
        self.assertEqual(
            extract_prb_mask_from_policy("o1-widen-prb-mask=0x03FF-tilt=6"),
            0x03FF,
        )
        self.assertIsNone(extract_prb_mask_from_policy("baseline-tilt=6"))
        self.assertEqual(format_prb_mask(0x00FF), "0x00FF")

        # Verify priority attribute is placed on <rpc> element cleanly
        rpc_xml = build_e3_edit_config_rpc(
            "m-1",
            "cell-1",
            admin_state="LOCKED",
            tx_id="tx-1",
            writer_origin="smo-rapp",
            priority=20,
        )
        root = ET.fromstring(rpc_xml)
        self.assertEqual(root.get("priority"), "20")
        self.assertEqual(root.get("writer-origin"), "smo-rapp")


class TestCrossInterfaceE3O1Scenarios(unittest.TestCase):
    def _assert_report(self, report: dict) -> None:
        self.assertEqual(report["schema"], "e3-o1-closed-loop-v1")
        self.assertEqual(report["e3_backend"], "builtin-e3ap-posix-json")
        by_id = {s["id"]: s for s in report["scenarios"]}
        self.assertEqual(set(by_id), {"E3-H2", "E3-LEASE", "E3-PRB-UNION"})

        # 1. Backhaul-Stall H2 (cell-1)
        h2 = by_id["E3-H2"]
        self.assertEqual(h2["q1_state"], "UNLOCKED")
        self.assertEqual(h2["s1_naive_verdict"], "WRONG_CREDIT")
        self.assertEqual(h2["q2_m4b_verdict"], "NOT_MINE")
        self.assertEqual(h2["actual_writer"], "e3-dapp")
        self.assertEqual(h2["actual_writer_origin"], "isac-scheduler")
        self.assertNotEqual(h2["actual_session_id"], h2["expected_es_session_id"])
        self.assertEqual(h2["q3_verdict"], "SERVICE_OK")
        self.assertTrue(h2["cqr_verified"])
        self.assertEqual(h2["decision"], "NOT_MINE_DO_NOT_CREDIT")

        # 2. E3 Priority Lease Protection (cell-1)
        lease = by_id["E3-LEASE"]
        self.assertEqual(lease["lease_holder"], "e3-dapp")
        self.assertEqual(lease["lease_priority"], 90)
        self.assertEqual(lease["lease_ttl_secs"], 300)
        self.assertEqual(lease["o1_rapp_priority"], 20)
        self.assertTrue(lease["o1_rejected_pre_commit"])
        self.assertEqual(lease["error_app_tag"], "lease-priority-conflict")
        self.assertEqual(lease["q1_state"], "UNLOCKED")
        self.assertEqual(lease["q3_verdict"], "SERVICE_OK")
        self.assertEqual(lease["decision"], "LEASE_PROTECTED_PRE_COMMIT")

        # 3. Widening-Only PRB Blanking Union + Q3 Verification (cell-1)
        prb = by_id["E3-PRB-UNION"]
        self.assertEqual(prb["e3_initial_mask"], "0x00FF")
        self.assertTrue(prb["widen_accepted"])
        self.assertTrue(prb["narrow_rejected"])
        self.assertEqual(prb["narrow_error_code"], "MASK_NARROW_REJECTED")
        self.assertEqual(prb["effective_mask"], "0x03FF")
        self.assertEqual(prb["final_rrm_policy_id"], "o1-widen-prb-mask=0x03FF-tilt=6")
        self.assertEqual(prb["q3_verdict"], "SERVICE_OK")
        self.assertTrue(prb["cqr_verified"])
        self.assertEqual(prb["decision"], "WIDEN_ALLOWED_NARROW_REJECTED")

        md = format_markdown_summary(report)
        self.assertIn("E3 (dApp) + O1 (rApp)", md)
        self.assertIn("MASK_NARROW_REJECTED", md)
        self.assertIn("lease-priority-conflict", md)

    def test_three_scenarios_in_process(self) -> None:
        with E3O1Testbed(mode="in-process", prefer_builtin_rf=True, prefer_builtin_e3=True) as tb:
            self.assertEqual(tb.active_mode, "in-process")
            report = run_e3_o1_scenarios(tb)
            self._assert_report(report)

            # Verify higher-priority override (priority=95 > 90) succeeds while priority=20 fails
            with tb.open_e3_dapp("e3-override-check") as dapp:
                dapp.setup()
                ack = dapp.send_control_action(
                    E3DAppControlAction(
                        dapp_id="e3-override-check",
                        ran_function_id=1,
                        cell_id="cell-1",
                        action_type="ACQUIRE_LEASE",
                        action_data={"ttl_secs": 60},
                        priority=90,
                    )
                )
                self.assertTrue(ack.accepted)
                s_hi = tb.open_o1_session("rapp_lb")
                try:
                    hi_rep = s_hi.rpc(
                        build_e3_edit_config_rpc(
                            "hi-95",
                            "cell-1",
                            rrm_policy_id="emergency-override-tilt=6",
                            tx_id="tx-hi-95",
                            writer_origin="e2-xapp",
                            priority=95,
                        )
                    )
                    self.assertIsNone(parse_rpc_error(hi_rep))
                finally:
                    s_hi.close()

    def test_cli_json_and_output_in_process(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e3_cli_") as tmp:
            out_path = Path(tmp) / "e3_report.json"
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = e3_cli_main(["--mode", "in-process", "--json", "--output", str(out_path)])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self._assert_report(parsed)
            self.assertTrue(out_path.is_file())

    @unittest.skipUnless(
        discover_o1_netconfd_bin() is not None and paramiko is not None,
        "Requires o1-netconfd-rs binary and paramiko for live SSH2 NETCONF test",
    )
    def test_three_scenarios_live_ssh2_against_o1_netconfd_rs(self) -> None:
        with E3O1Testbed(mode="live-ssh", prefer_builtin_rf=True, prefer_builtin_e3=True) as tb:
            self.assertEqual(tb.active_mode, "live-ssh")
            report = run_e3_o1_scenarios(tb)
            self._assert_report(report)


if __name__ == "__main__":
    unittest.main()
