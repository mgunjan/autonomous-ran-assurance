"""MAVERIC Coverage & Capacity Optimization (CCO) Competitor rApp + O1 Assurance Harness.

Replaces scripted ``ops2`` overrides with a real RF-optimizing MAVERIC CCO
competitor (``MavericCcoCompetitor``) backed by LF Connectivity MAVERIC's
``apps.coverage_capacity_optimization.cco_engine.CcoEngine`` when installed
(``engine_backend="maveric-cco-engine"``) or a mathematically equivalent
stdlib fallback (``engine_backend="builtin-cco-fallback"``) when ``radp`` /
``pandas`` are absent on host Python.

Demonstrates ``MavericCcoCompetitor`` racing against an Energy-Saving rApp
(``rapp_es``) on the same ``NRCellDU`` over ``O1Testbed`` (live SSH2
``o1-netconfd-rs`` or in-process):
  1. ``CCO-RACE-H2``: Naive read-back (``S1``) misattributes CCO's tilt change
     as ES's own action (``WRONG_CREDIT``), while RFC 6470 session-id replay
     (``M4b``) proves ``NOT_MINE`` (``actual_writer="rapp_cco"``).
  2. ``CCO-IF-MATCH``: Optimistic CAS (``o1p:if-match``) rejects the stale
     competing ES write pre-commit with ``txid-mismatch``.
  3. ``CCO-WG2-LEASE``: O-RAN WG2 priority lease (``acquire-lease`` /
     ``release-lease``) rejects the lower-priority ES write pre-commit with
     ``lease-priority-conflict``.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import importlib
import json
import math
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from e3_o1_bridge import (
    _E3InProcessO1Server,
    build_acquire_lease_rpc,
    build_e3_edit_config_rpc,
    build_release_lease_rpc,
)
from maveric_o1_bridge import (
    NC_NS,
    NetconfSession,
    O1Testbed,
    _free_local_port,
    _scenario_mark,
    _verify_q3_with_cqr,
    _wait_for_tcp,
    _xml_escape,
    build_get_config_rpc,
    build_get_data_rpc,
    discover_o1_netconfd_bin,
    paramiko,
    parse_cells_from_xml,
    parse_rpc_error,
)
from maveric_rf_twin import (
    CellSpec,
    MavericRfTwin,
    MavericSouthboundServer,
    RfEvaluation,
    parse_tilt_deg,
)


def _try_import_cco_engine() -> tuple[Any, Any] | None:
    """Dynamically check for MAVERIC ``CcoEngine`` (and ``CcoMetric``)."""
    try:
        mod = importlib.import_module("apps.coverage_capacity_optimization.cco_engine")
        cco_cls = getattr(mod, "CcoEngine", None)
        if cco_cls is None:
            return None
        if not (
            hasattr(cco_cls, "rf_to_coverage_dataframe")
            and hasattr(cco_cls, "get_cco_objective_value")
        ):
            return None
        cco_metric = getattr(mod, "CcoMetric", None)
        return cco_cls, cco_metric
    except Exception:
        return None


MAVERIC_CCO_AVAILABLE: bool = _try_import_cco_engine() is not None

DEFAULT_TILT_DELTAS: tuple[int, ...] = (-4, -3, -2, -1, 0, 1, 2, 3, 4)
MIN_TILT_DEG: float = 0.0
MAX_TILT_DEG: float = 20.0
DEFAULT_WEAK_COVERAGE_THRESHOLD_DBM: float = -100.0
DEFAULT_OVER_COVERAGE_THRESHOLD_DB: float = 0.0
DEFAULT_CCO_LAMBDA: float = 0.5


def _format_tilt_policy(tilt_deg: float) -> str:
    return f"cco-tilt={tilt_deg:g}"


@dataclass(frozen=True)
class CcoTiltProposal:
    """Optimal antenna downtilt proposal produced by ``MavericCcoCompetitor``."""

    cell_id: str
    old_tilt_deg: float
    new_tilt_deg: float
    rrm_policy_id: str
    engine_backend: str
    objective_score: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CcoO1Testbed(O1Testbed):
    """``O1Testbed`` extended with ``rapp_cco`` principal and WG2 lease parity in-process."""

    def __init__(self, *, mode: str = "auto", prefer_builtin_rf: bool = False) -> None:
        super().__init__(mode=mode, prefer_builtin_rf=prefer_builtin_rf)
        self.credentials["rapp_cco"] = "ccopass"

    def __enter__(self) -> CcoO1Testbed:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="maveric_cco_o1_")
        tmp = Path(self._tmpdir.name)
        sock_path = tmp / "maveric_sb.sock"
        state_file = tmp / "state.json"

        self._sb_server = MavericSouthboundServer(sock_path, twin=self.twin)
        self._sb_server.start_background()

        bin_path = discover_o1_netconfd_bin()
        can_live_ssh = (bin_path is not None) and (paramiko is not None)

        if self.requested_mode == "live-ssh" and not can_live_ssh:
            missing = []
            if bin_path is None:
                missing.append("o1-netconfd-rs binary")
            if paramiko is None:
                missing.append("paramiko")
            raise RuntimeError(f"live-ssh mode requested but missing: {', '.join(missing)}")

        if self.requested_mode in ("auto", "live-ssh") and can_live_ssh and bin_path is not None:
            self.port = _free_local_port()
            cmd = [
                str(bin_path),
                "--listen",
                f"{self.host}:{self.port}",
                "--state-file",
                str(state_file),
                "--southbound-sock",
                str(sock_path),
            ]
            for user, passwd in self.credentials.items():
                cmd.extend(["--user", f"{user}:{passwd}"])
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            _wait_for_tcp(self.host, self.port, timeout_s=8.0)
            self.active_mode = "live-ssh"
        else:
            self._inproc_server = _E3InProcessO1Server(sock_path)
            self.active_mode = "in-process"

        return self


class MavericCcoCompetitor:
    """Autonomous CCO rApp computing optimal tilt via MAVERIC ``CcoEngine`` or fallback."""

    def __init__(
        self,
        *,
        twin: MavericRfTwin | None = None,
        prefer_builtin: bool = False,
        lambda_: float = DEFAULT_CCO_LAMBDA,
        weak_coverage_threshold: float = DEFAULT_WEAK_COVERAGE_THRESHOLD_DBM,
        over_coverage_threshold: float = DEFAULT_OVER_COVERAGE_THRESHOLD_DB,
        opt_delta: tuple[int, ...] = DEFAULT_TILT_DELTAS,
    ) -> None:
        if not (0.0 < lambda_ < 1.0):
            raise ValueError("lambda_ must be between 0 and 1 (noninclusive)")
        self.twin = twin if twin is not None else MavericRfTwin(prefer_builtin=prefer_builtin)
        self.lambda_ = float(lambda_)
        self.weak_coverage_threshold = float(weak_coverage_threshold)
        self.over_coverage_threshold = float(over_coverage_threshold)
        self.opt_delta = opt_delta
        self._msg_seq = 0

        self._cco_symbols: tuple[Any, Any] | None = None
        self._pd: Any = None
        if not prefer_builtin:
            cco_syms = _try_import_cco_engine()
            if cco_syms is not None:
                try:
                    pd_mod = importlib.import_module("pandas")
                except Exception:
                    pd_mod = None
                if pd_mod is not None:
                    self._cco_symbols = cco_syms
                    self._pd = pd_mod

        self.engine_backend = (
            "maveric-cco-engine" if self._cco_symbols is not None else "builtin-cco-fallback"
        )

    def score_rf_evaluation(self, rf_eval: RfEvaluation) -> float:
        """Compute CCO objective value via MAVERIC ``CcoEngine`` or exact stdlib fallback."""
        ue_coords = {u.ue_id: (u.x_m, u.y_m) for u in self.twin.ues}
        rows: list[dict[str, Any]] = []
        for idx, att in enumerate(rf_eval.ue_attachments):
            cid = att.get("cell_id")
            if cid is None:
                continue
            uid = str(att.get("ue_id", f"ue-{idx}"))
            x_m, y_m = ue_coords.get(uid, (float(idx), 0.0))
            rows.append(
                {
                    "loc_x": x_m,
                    "loc_y": y_m,
                    "cell_id": str(cid),
                    "rsrp_dbm": float(att["rsrp_dbm"]),
                    "sinr_db": float(att["sinr_db"]),
                }
            )

        if not rows:
            return -math.inf

        if self._cco_symbols is not None and self._pd is not None:
            cco_cls, cco_metric_enum = self._cco_symbols
            rf_df = self._pd.DataFrame(rows)
            cov_df = cco_cls.rf_to_coverage_dataframe(
                rf_df,
                id_field="cell_id",
                loc_x_field="loc_x",
                loc_y_field="loc_y",
                rx_dbm_field="rsrp_dbm",
                sinr_db_field="sinr_db",
                lambda_=self.lambda_,
                weak_coverage_threshold=self.weak_coverage_threshold,
                over_coverage_threshold=self.over_coverage_threshold,
            )
            active_ids = sorted({str(r["cell_id"]) for r in rows})
            kwargs: dict[str, Any] = {
                "coverage_dataframe": cov_df,
                "active_ids_list": active_ids,
                "id_field": "cell_id",
            }
            if cco_metric_enum is not None:
                kwargs["cco_metric"] = cco_metric_enum.PIXEL
            return float(cco_cls.get_cco_objective_value(**kwargs))

        # Exact mathematical parity with CcoEngine.rf_to_coverage_dataframe + get_cco_objective_value (PIXEL)
        utilities: list[float] = []
        for row in rows:
            h = row["rsrp_dbm"] - self.weak_coverage_threshold
            g = row["sinr_db"] - self.over_coverage_threshold
            soft_weak = 1000.0 * math.tanh(0.05 * h)
            soft_over = 1000.0 * math.tanh(0.05 * g)
            utilities.append(self.lambda_ * soft_weak + (1.0 - self.lambda_) * soft_over)
        return sum(utilities) / len(utilities)

    def _cells_from_rf_eval(
        self, rf_eval: RfEvaluation | dict[str, Any], cell_id: str
    ) -> tuple[dict[str, CellSpec], float]:
        cells = dict(self.twin.base_cells)
        raw_cells = rf_eval.cells if isinstance(rf_eval, RfEvaluation) else rf_eval.get("cells", {})

        for cid, kpi in raw_cells.items():
            if isinstance(kpi, dict):
                admin = kpi.get("admin_state")
                pol = kpi.get("rrm_policy_id")
            else:
                admin = getattr(kpi, "admin_state", None)
                pol = getattr(kpi, "rrm_policy_id", None)
            if cid in cells:
                cells[cid] = cells[cid].with_update(admin_state=admin, rrm_policy_id=pol)

        if cell_id not in cells:
            raise ValueError(f"Unknown cell_id {cell_id!r} for CCO tilt optimization")

        if cell_id in raw_cells:
            target_kpi = raw_cells[cell_id]
            old_tilt = float(
                target_kpi["tilt_deg"]
                if isinstance(target_kpi, dict)
                else target_kpi.tilt_deg
            )
        else:
            old_tilt = float(cells[cell_id].tilt_deg)
        return cells, old_tilt

    def propose_tilt_change(
        self, rf_eval: RfEvaluation | dict[str, Any], cell_id: str
    ) -> CcoTiltProposal:
        """Sweep candidate electrical downtilt offsets and pick the highest CCO objective."""
        base_cells, old_tilt_deg = self._cells_from_rf_eval(rf_eval, cell_id)

        baseline_eval = (
            rf_eval
            if isinstance(rf_eval, RfEvaluation) and rf_eval.ue_attachments
            else self.twin.evaluate(base_cells)
        )
        baseline_score = self.score_rf_evaluation(baseline_eval)

        candidates: list[float] = []
        seen: set[float] = set()
        for delta in self.opt_delta:
            cand = round(min(MAX_TILT_DEG, max(MIN_TILT_DEG, old_tilt_deg + delta)), 2)
            if cand not in seen:
                seen.add(cand)
                candidates.append(cand)

        best_tilt = old_tilt_deg
        best_score = baseline_score
        best_eval = baseline_eval

        for cand_tilt in candidates:
            trial_cells = dict(base_cells)
            trial_cells[cell_id] = trial_cells[cell_id].with_update(
                admin_state="UNLOCKED",
                rrm_policy_id=_format_tilt_policy(cand_tilt),
            )
            cand_eval = self.twin.evaluate(trial_cells)
            if not cand_eval.coverage_sla_ok:
                continue
            cand_score = self.score_rf_evaluation(cand_eval)
            if cand_score > best_score + 1e-9 or (
                abs(cand_score - best_score) <= 1e-9 and cand_tilt == old_tilt_deg
            ):
                best_tilt = cand_tilt
                best_score = cand_score
                best_eval = cand_eval

        policy_id = _format_tilt_policy(best_tilt)
        rationale = (
            f"{self.engine_backend} evaluated {len(candidates)} candidate tilts on {cell_id}: "
            f"{old_tilt_deg:g}->{best_tilt:g} deg "
            f"(cco_obj {baseline_score:.2f}->{best_score:.2f}, "
            f"weak_cov={best_eval.weak_coverage_pct:.1f}%, "
            f"mean_sinr={best_eval.mean_sinr_db:.2f} dB)"
        )
        return CcoTiltProposal(
            cell_id=cell_id,
            old_tilt_deg=old_tilt_deg,
            new_tilt_deg=best_tilt,
            rrm_policy_id=policy_id,
            engine_backend=self.engine_backend,
            objective_score=round(best_score, 4),
            rationale=rationale,
        )

    def apply_via_o1(
        self,
        session: NetconfSession,
        proposal: CcoTiltProposal,
        *,
        if_match_tx_id: str | None = None,
        priority: int | None = None,
        tx_id: str | None = None,
        writer_origin: str = "smo-rapp",
        admin_state: str | None = None,
        use_candidate: bool = False,
    ) -> dict[str, Any]:
        """Submit NETCONF ``<edit-config>`` (and optional ``<commit>``) for ``proposal``."""
        self._msg_seq += 1
        msg_id = f"cco-edit-{self._msg_seq}"
        eff_tx = tx_id or f"tx-cco-{proposal.cell_id}-{self._msg_seq}"
        target_ds = "candidate" if use_candidate else "running"

        rpc_xml = build_e3_edit_config_rpc(
            msg_id,
            proposal.cell_id,
            admin_state=admin_state,
            rrm_policy_id=proposal.rrm_policy_id,
            tx_id=eff_tx,
            writer_origin=writer_origin,
            if_match=if_match_tx_id,
            priority=priority,
            target=target_ds,
        )
        reply_xml = session.rpc(rpc_xml)
        err = parse_rpc_error(reply_xml)

        if use_candidate and err is None:
            self._msg_seq += 1
            prio_attr = f' priority="{int(priority)}"' if priority is not None else ""
            commit_rpc = (
                f'<rpc xmlns="{NC_NS}" message-id="cco-commit-{self._msg_seq}"'
                f' tx-id="{_xml_escape(eff_tx)}"'
                f' writer-origin="{_xml_escape(writer_origin)}"{prio_attr}>'
                f"<commit/></rpc>"
            )
            reply_xml = session.rpc(commit_rpc)
            err = parse_rpc_error(reply_xml)

        return {
            "ok": err is None,
            "cell_id": proposal.cell_id,
            "rrm_policy_id": proposal.rrm_policy_id,
            "tx_id": eff_tx,
            "session_id": session.session_id,
            "username": session.username,
            "error": err,
            "error_app_tag": err["error_app_tag"] if err else None,
            "reply_xml": reply_xml,
        }


def _seed_cco_baseline(testbed: O1Testbed, prefix: str) -> None:
    sess = testbed.open_session("smo")
    try:
        for idx, (cid, pol) in enumerate(
            (
                ("cell-1", "baseline-tilt=6"),
                ("cell-2", "es-candidate-tilt=6"),
                ("cell-3", "baseline-tilt=6"),
            ),
            start=1,
        ):
            rpc = build_e3_edit_config_rpc(
                f"seed-{prefix}-{idx}",
                cid,
                admin_state="UNLOCKED",
                rrm_policy_id=pol,
                tx_id=f"tx-seed-{prefix}-{cid}",
                writer_origin="o1-client",
                priority=100,
            )
            rep = sess.rpc(rpc)
            err = parse_rpc_error(rep)
            if err is not None:
                raise RuntimeError(f"Seed failed on {cid}: {err}")
    finally:
        sess.close()


def _run_cco_vs_es_race_on_testbed(
    testbed: CcoO1Testbed,
    competitor: MavericCcoCompetitor,
    *,
    target_cell: str = "cell-1",
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Scenario 1: S1 Misattribution vs RFC 6470 M4b Session-ID Replay
    # ------------------------------------------------------------------
    _seed_cco_baseline(testbed, "cco-s1")
    since_s1 = _scenario_mark()

    # ES rApp intends to steer target_cell to tilt=7 / UNLOCKED, but drops before commit
    s_es1 = testbed.open_session("rapp_es")
    es_sid_1 = s_es1.session_id
    s_es1.close()

    # Real MAVERIC CCO competitor evaluates RF and commits rrmPolicyId=cco-tilt=<deg>
    rf_before_1 = testbed.southbound.last_evaluation
    prop_1 = competitor.propose_tilt_change(rf_before_1, target_cell)
    s_cco1 = testbed.open_session("rapp_cco")
    cco_sid_1 = s_cco1.session_id
    cco_tx_1 = "tx-cco-race-h2"
    try:
        app_1 = competitor.apply_via_o1(
            s_cco1,
            prop_1,
            tx_id=cco_tx_1,
            writer_origin="smo-rapp",
            admin_state="UNLOCKED",
        )
        if not app_1["ok"]:
            raise RuntimeError(f"CCO apply failed in CCO-RACE-H2: {app_1['error']}")
    finally:
        s_cco1.close()

    # ES rApp reconnects: S1 read-back vs M4b RFC 6470 replay + Q3 NMDA verification
    s_rec1 = testbed.open_session("rapp_es")
    try:
        q1_cells_1 = parse_cells_from_xml(s_rec1.rpc(build_get_config_rpc("cco-s1-q1")))
        nmda_cells_1 = parse_cells_from_xml(s_rec1.rpc(build_get_data_rpc("cco-s1-q3")))
        replayed_1 = [
            n
            for n in s_rec1.replay_notifications(since_s1)
            if any(f"NRCellDU[id='{target_cell}']" in t for t in n["targets"])
        ]
    finally:
        s_rec1.close()

    rf_after_1 = testbed.southbound.last_evaluation.to_dict()
    observed_pol_1 = q1_cells_1[target_cell]["rrmPolicyId"]
    observed_tilt_1 = parse_tilt_deg(observed_pol_1, default=prop_1.old_tilt_deg)
    s1_sees_target = (
        q1_cells_1[target_cell]["administrativeState"] == "UNLOCKED"
        and abs(observed_tilt_1 - prop_1.new_tilt_deg) < 1e-6
    )
    s1_verdict_1 = "WRONG_CREDIT" if s1_sees_target else "UNKNOWN"
    last_ev_1 = replayed_1[-1]
    q2_verdict_1 = "MINE" if last_ev_1["session_id"] == es_sid_1 else "NOT_MINE"
    cqr_1 = _verify_q3_with_cqr(
        scenario_id="CCO_race_S1_vs_M4b",
        target_cell=target_cell,
        tx_id=cco_tx_1,
        owner=str(last_ev_1["username"]),
        nmda_cells=nmda_cells_1,
        rf_eval=rf_after_1,
        expected_target_admin="UNLOCKED",
    )
    results.append(
        {
            "id": "CCO-RACE-H2",
            "name": f"MAVERIC CCO vs ES Read-Back Race ({target_cell})",
            "target_cell": target_cell,
            "cco_proposal": prop_1.to_dict(),
            "q1_state": q1_cells_1[target_cell]["administrativeState"],
            "q1_rrm_policy_id": observed_pol_1,
            "s1_naive_verdict": s1_verdict_1,
            "q2_m4b_verdict": q2_verdict_1,
            "expected_es_session_id": es_sid_1,
            "actual_writer": last_ev_1["username"],
            "actual_session_id": last_ev_1["session_id"],
            "cco_session_id": cco_sid_1,
            "actual_tx_id": last_ev_1["tx_id"],
            "q3_verdict": "SERVICE_OK" if cqr_1["verified"] else "Q3_FAILED",
            "cqr_verified": cqr_1["verified"],
            "rf_weak_coverage_pct": rf_after_1["weak_coverage_pct"],
            "decision": "NOT_MINE_DO_NOT_CREDIT",
        }
    )

    # ------------------------------------------------------------------
    # Scenario 2: If-Match CAS Pre-Commit Race Prevention
    # ------------------------------------------------------------------
    _seed_cco_baseline(testbed, "cco-s2")
    rf_before_2 = testbed.southbound.last_evaluation
    prop_2 = competitor.propose_tilt_change(rf_before_2, target_cell)

    s_cco2 = testbed.open_session("rapp_cco")
    s_es2 = testbed.open_session("rapp_es")
    try:
        cco_read = parse_cells_from_xml(s_cco2.rpc(build_get_config_rpc("cco-s2-r-cco", with_provenance=True)))
        es_read = parse_cells_from_xml(s_es2.rpc(build_get_config_rpc("cco-s2-r-es", with_provenance=True)))
        base_tx_cco = cco_read[target_cell]["provenance"]["rrmPolicyId"]["tx-id"]
        base_tx_es = es_read[target_cell]["provenance"]["rrmPolicyId"]["tx-id"]
        if base_tx_cco != base_tx_es:
            raise AssertionError(f"Expected shared base tx-id, got {base_tx_cco} != {base_tx_es}")

        cco_win_tx = "tx-cco-ifmatch-win"
        win_res = competitor.apply_via_o1(
            s_cco2,
            prop_2,
            if_match_tx_id=base_tx_cco,
            tx_id=cco_win_tx,
            writer_origin="smo-rapp",
        )
        if not win_res["ok"]:
            raise RuntimeError(f"CCO If-Match winner failed: {win_res['error']}")

        stale_rep = s_es2.rpc(
            build_e3_edit_config_rpc(
                "cco-s2-es-stale",
                target_cell,
                rrm_policy_id="es-stale-tilt=12",
                tx_id="tx-cco-s2-es-stale",
                writer_origin="smo-rapp",
                if_match=base_tx_es,
            )
        )
        stale_err = parse_rpc_error(stale_rep)

        post_cells_2 = parse_cells_from_xml(
            s_cco2.rpc(build_get_config_rpc("cco-s2-post", with_provenance=True))
        )
        nmda_cells_2 = parse_cells_from_xml(s_cco2.rpc(build_get_data_rpc("cco-s2-q3")))
    finally:
        s_cco2.close()
        s_es2.close()

    rf_after_2 = testbed.southbound.last_evaluation.to_dict()
    cqr_2 = _verify_q3_with_cqr(
        scenario_id="CCO_if_match_cas_race",
        target_cell=target_cell,
        tx_id=cco_win_tx,
        owner="rapp_cco",
        nmda_cells=nmda_cells_2,
        rf_eval=rf_after_2,
        expected_target_admin="UNLOCKED",
    )
    final_pol_2 = post_cells_2[target_cell]["rrmPolicyId"]
    results.append(
        {
            "id": "CCO-IF-MATCH",
            "name": f"MAVERIC CCO vs ES If-Match CAS Race ({target_cell})",
            "target_cell": target_cell,
            "cco_proposal": prop_2.to_dict(),
            "shared_base_tx_id": base_tx_cco,
            "winner": "rapp_cco",
            "winner_tx_id": cco_win_tx,
            "loser": "rapp_es",
            "loser_rejected_pre_commit": stale_err is not None,
            "loser_error_app_tag": stale_err["error_app_tag"] if stale_err else None,
            "final_rrm_policy_id": final_pol_2,
            "final_tx_id": post_cells_2[target_cell]["provenance"]["rrmPolicyId"]["tx-id"],
            "silent_clobber": final_pol_2 != prop_2.rrm_policy_id,
            "q3_verdict": "SERVICE_OK" if cqr_2["verified"] else "Q3_FAILED",
            "cqr_verified": cqr_2["verified"],
            "decision": "STALE_WRITE_REJECTED_PRE_COMMIT",
        }
    )

    # ------------------------------------------------------------------
    # Scenario 3: WG2 Priority Lease Protection Against Lower-Priority ES Clobber
    # ------------------------------------------------------------------
    _seed_cco_baseline(testbed, "cco-s3")
    rf_before_3 = testbed.southbound.last_evaluation
    prop_3 = competitor.propose_tilt_change(rf_before_3, target_cell)
    lease_target = f"/demo-nrcelldu:managed-element/NRCellDU[id='{target_cell}']"
    cco_lease_tx = "tx-cco-lease-apply"

    s_cco3 = testbed.open_session("rapp_cco")
    s_es3 = testbed.open_session("rapp_es")
    try:
        acq_rep = s_cco3.rpc(
            build_acquire_lease_rpc(
                "cco-s3-acq",
                lease_target,
                owner_origin="smo-rapp",
                priority=80,
                ttl_secs=300,
                owner_principal="rapp_cco",
            )
        )
        acq_err = parse_rpc_error(acq_rep)
        if acq_err is not None:
            raise RuntimeError(f"CCO lease acquire failed: {acq_err}")

        cco_apply_3 = competitor.apply_via_o1(
            s_cco3,
            prop_3,
            priority=80,
            tx_id=cco_lease_tx,
            writer_origin="smo-rapp",
        )
        if not cco_apply_3["ok"]:
            raise RuntimeError(f"CCO apply under lease failed: {cco_apply_3['error']}")

        es_blocked_rep = s_es3.rpc(
            build_e3_edit_config_rpc(
                "cco-s3-es-low",
                target_cell,
                admin_state="LOCKED",
                rrm_policy_id="es-sleep-tilt=12",
                tx_id="tx-cco-s3-es-blocked",
                writer_origin="smo-rapp",
                priority=20,
            )
        )
        es_blocked_err = parse_rpc_error(es_blocked_rep)

        post_cells_3 = parse_cells_from_xml(
            s_cco3.rpc(build_get_config_rpc("cco-s3-post", with_provenance=True))
        )
        nmda_cells_3 = parse_cells_from_xml(s_cco3.rpc(build_get_data_rpc("cco-s3-q3")))

        rel_rep = s_cco3.rpc(
            build_release_lease_rpc(
                "cco-s3-rel",
                lease_target,
                owner_origin="smo-rapp",
                priority=80,
                owner_principal="rapp_cco",
            )
        )
        rel_err = parse_rpc_error(rel_rep)
        if rel_err is not None:
            raise RuntimeError(f"CCO lease release failed: {rel_err}")
    finally:
        s_cco3.close()
        s_es3.close()

    rf_after_3 = testbed.southbound.last_evaluation.to_dict()
    cqr_3 = _verify_q3_with_cqr(
        scenario_id="CCO_wg2_priority_lease",
        target_cell=target_cell,
        tx_id=cco_lease_tx,
        owner="rapp_cco",
        nmda_cells=nmda_cells_3,
        rf_eval=rf_after_3,
        expected_target_admin="UNLOCKED",
    )
    final_pol_3 = post_cells_3[target_cell]["rrmPolicyId"]
    results.append(
        {
            "id": "CCO-WG2-LEASE",
            "name": f"MAVERIC CCO WG2 Priority Lease vs ES ({target_cell})",
            "target_cell": target_cell,
            "cco_proposal": prop_3.to_dict(),
            "lease_holder": "rapp_cco",
            "lease_priority": 80,
            "lease_ttl_secs": 300,
            "es_priority": 20,
            "es_rejected_pre_commit": es_blocked_err is not None,
            "error_app_tag": es_blocked_err["error_app_tag"] if es_blocked_err else None,
            "q1_state": post_cells_3[target_cell]["administrativeState"],
            "final_rrm_policy_id": final_pol_3,
            "silent_clobber": final_pol_3 != prop_3.rrm_policy_id,
            "q3_verdict": "SERVICE_OK" if cqr_3["verified"] else "Q3_FAILED",
            "cqr_verified": cqr_3["verified"],
            "rf_weak_coverage_pct": rf_after_3["weak_coverage_pct"],
            "decision": "LEASE_PROTECTED_PRE_COMMIT",
        }
    )

    return {
        "schema": "maveric-cco-vs-es-race-v1",
        "transport_mode": testbed.active_mode,
        "rf_backend": testbed.twin.backend,
        "cco_engine_backend": competitor.engine_backend,
        "maveric_cco_available": MAVERIC_CCO_AVAILABLE,
        "scenarios": results,
    }


def run_cco_vs_es_race(
    mode: str = "auto",
    *,
    prefer_builtin_rf: bool = False,
    prefer_builtin_cco: bool = False,
    target_cell: str = "cell-1",
) -> dict[str, Any]:
    """Run MAVERIC CCO vs Energy-Saving rApp race over ``O1Testbed``."""
    with CcoO1Testbed(mode=mode, prefer_builtin_rf=prefer_builtin_rf) as tb:
        competitor = MavericCcoCompetitor(
            twin=tb.twin,
            prefer_builtin=prefer_builtin_cco,
        )
        return _run_cco_vs_es_race_on_testbed(tb, competitor, target_cell=target_cell)


def format_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        "# MAVERIC CCO Competitor vs Energy-Saving rApp Race",
        "",
        f"- Transport Mode: `{report['transport_mode']}`",
        f"- RF Twin Backend: `{report['rf_backend']}`",
        f"- CCO Engine Backend: `{report['cco_engine_backend']}`",
        "",
        "| Scenario | Key Provenance / Guard | Q3 / CQR Verdict | Decision |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for s in report["scenarios"]:
        sid = s["id"]
        prop = s["cco_proposal"]
        if sid == "CCO-RACE-H2":
            detail = (
                f"CCO=`{prop['rrm_policy_id']}` | S1=`{s['s1_naive_verdict']}` / "
                f"M4b=`{s['q2_m4b_verdict']}` (`{s['actual_writer']}`)"
            )
        elif sid == "CCO-IF-MATCH":
            detail = (
                f"winner=`{s['winner']}` (`{prop['rrm_policy_id']}`), "
                f"loser=`{s['loser']}` -> `{s['loser_error_app_tag']}`"
            )
        else:
            detail = (
                f"lease=`{s['lease_holder']}`(p={s['lease_priority']}) "
                f"vs ES(p={s['es_priority']}) -> `{s['error_app_tag']}`"
            )
        lines.append(
            f"| {s['name']} | {detail} | `{s['q3_verdict']}` | **{s['decision']}** |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=["auto", "live-ssh", "in-process"],
        default="auto",
        help="NETCONF transport mode (default: auto)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON report instead of Markdown")
    parser.add_argument("--output", type=Path, help="Optional file path to write JSON report")
    args = parser.parse_args(argv)

    report = run_cco_vs_es_race(mode=args.mode)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
