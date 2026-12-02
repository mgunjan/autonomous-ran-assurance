"""MAVERIC RF Digital Twin adapter and o1-netconfd-rs AF_UNIX southbound server.

Provides:
1. ``MavericRfTwin``: dynamically binds LF Connectivity MAVERIC (``radp`` +
   ``CcoEngine`` + ``BayesianDigitalTwin``) when installed in the Python
   environment (``backend="maveric-radp"``), and falls back seamlessly to a
   deterministic, zero-dependency 3GPP-style 3-cell / 30-UE propagation and
   attachment model (``backend="builtin-3gpp-rf"``) for fast CI/local runs.
2. ``MavericSouthboundServer``: newline-delimited JSON ``AF_UNIX`` server
   speaking ``o1-netconfd-rs --southbound-sock``'s two-phase protocol
   (``validate`` -> ``apply`` -> ``abort`` -> ``WireSouthboundReply``).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import importlib
import json
import math
import os
from pathlib import Path
import re
import socketserver
import threading
from typing import Any

TILT_PATTERN = re.compile(r"tilt\s*=\s*(-?\d+(?:\.\d+)?)", re.IGNORECASE)
VALID_ADMIN_STATES = frozenset({"LOCKED", "UNLOCKED", "SHUTTINGDOWN"})
WEAK_RSRP_DBM = -105.0
WEAK_SINR_DB = 0.0
DEFAULT_WEAK_COV_SLA_PCT = 15.0
DEFAULT_MIN_MEAN_SINR_DB = 2.0
DEFAULT_MAX_LATENCY_MS = 12.0


def parse_tilt_deg(rrm_policy_id: str | None, default: float = 6.0) -> float:
    """Extract electrical/mechanical downtilt angle from ``rrmPolicyId``."""
    if not rrm_policy_id:
        return default
    match = TILT_PATTERN.search(rrm_policy_id)
    if not match:
        return default
    return float(match.group(1))


def _wrap_deg_180(angle_deg: float) -> float:
    wrapped = (angle_deg + 180.0) % 360.0 - 180.0
    return wrapped


@dataclass
class CellSpec:
    cell_id: str
    x_m: float
    y_m: float
    azimuth_deg: float
    tx_power_dbm: float = 43.0
    bandwidth_mhz: float = 100.0
    admin_state: str = "UNLOCKED"
    rrm_policy_id: str = "baseline-tilt=6"
    tilt_deg: float = 6.0

    def with_update(
        self,
        *,
        admin_state: str | None = None,
        rrm_policy_id: str | None = None,
    ) -> CellSpec:
        new_policy = rrm_policy_id if rrm_policy_id is not None else self.rrm_policy_id
        return CellSpec(
            cell_id=self.cell_id,
            x_m=self.x_m,
            y_m=self.y_m,
            azimuth_deg=self.azimuth_deg,
            tx_power_dbm=self.tx_power_dbm,
            bandwidth_mhz=self.bandwidth_mhz,
            admin_state=admin_state if admin_state is not None else self.admin_state,
            rrm_policy_id=new_policy,
            tilt_deg=parse_tilt_deg(new_policy, default=self.tilt_deg),
        )


@dataclass(frozen=True)
class UeSpec:
    ue_id: str
    x_m: float
    y_m: float
    demand_mbps: float
    slice_snssai: str


@dataclass(frozen=True)
class SliceKpi:
    snssai: str
    dl_thp_mbps: float
    ul_thp_mbps: float
    ran_latency_ms: float
    prb_used_pct: int
    active_ues: int

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "snssai": self.snssai,
            "dl_thp_mbps": f"{self.dl_thp_mbps:.1f}",
            "ul_thp_mbps": f"{self.ul_thp_mbps:.1f}",
            "ran_latency_ms": f"{self.ran_latency_ms:.1f}",
            "prb_used_pct": int(self.prb_used_pct),
            "active_ues": int(self.active_ues),
        }


@dataclass(frozen=True)
class CellKpi:
    cell_id: str
    admin_state: str
    rrm_policy_id: str
    tilt_deg: float
    operational_state: str
    availability_status: str
    cell_state: str
    active_ues: int
    prb_used_pct: int
    mean_rsrp_dbm: float
    mean_sinr_db: float
    dl_thp_mbps: float
    ul_thp_mbps: float
    ran_latency_ms: float
    slices: tuple[SliceKpi, ...]
    last_error: str | None = None

    def to_wire_operational_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "kind": "NRCellDU",
            "id": self.cell_id,
            "operational_state": self.operational_state,
            "availability_status": self.availability_status,
            "cell_state": self.cell_state,
            "origin": "or:dynamic",
            "slices": [s.to_wire_dict() for s in self.slices],
        }
        if self.last_error:
            entry["last_error"] = self.last_error
        return entry


@dataclass(frozen=True)
class RfEvaluation:
    backend: str
    cells: dict[str, CellKpi]
    weak_coverage_pct: float
    mean_sinr_db: float
    p10_sinr_db: float
    total_dl_thp_mbps: float
    coverage_sla_ok: bool
    sla_violations: tuple[str, ...]
    ue_attachments: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "weak_coverage_pct": round(self.weak_coverage_pct, 2),
            "mean_sinr_db": round(self.mean_sinr_db, 2),
            "p10_sinr_db": round(self.p10_sinr_db, 2),
            "total_dl_thp_mbps": round(self.total_dl_thp_mbps, 2),
            "coverage_sla_ok": self.coverage_sla_ok,
            "sla_violations": list(self.sla_violations),
            "cells": {cid: asdict(kpi) for cid, kpi in self.cells.items()},
        }


def default_cells() -> dict[str, CellSpec]:
    """3-sector / multi-layer RAN topology: high-load macro cell-1, ES-candidate cell-2, neighbor cell-3."""
    return {
        "cell-1": CellSpec(
            cell_id="cell-1",
            x_m=0.0,
            y_m=0.0,
            azimuth_deg=180.0,
            tx_power_dbm=43.0,
            bandwidth_mhz=100.0,
            admin_state="UNLOCKED",
            rrm_policy_id="baseline-tilt=6",
            tilt_deg=6.0,
        ),
        "cell-2": CellSpec(
            cell_id="cell-2",
            x_m=180.0,
            y_m=70.0,
            azimuth_deg=45.0,
            tx_power_dbm=40.0,
            bandwidth_mhz=100.0,
            admin_state="UNLOCKED",
            rrm_policy_id="es-candidate-tilt=6",
            tilt_deg=6.0,
        ),
        "cell-3": CellSpec(
            cell_id="cell-3",
            x_m=180.0,
            y_m=-30.0,
            azimuth_deg=-15.0,
            tx_power_dbm=43.0,
            bandwidth_mhz=100.0,
            admin_state="UNLOCKED",
            rrm_policy_id="baseline-tilt=6",
            tilt_deg=6.0,
        ),
    }


def default_ues() -> list[UeSpec]:
    """Deterministic 30-UE distribution across hotspot (cell-1), offloadable capacity (cell-2), and cell-3."""
    # 15 UEs in cell-1's West-facing primary hotspot (isolated from East-facing cell-2/cell-3)
    cell1_coords = [
        (-80.0, -40.0), (-95.0, 25.0), (-120.0, -10.0), (-140.0, 55.0),
        (-160.0, -65.0), (-185.0, 15.0), (-210.0, -35.0), (-235.0, 45.0),
        (-255.0, -80.0), (-280.0, 10.0), (-110.0, 90.0), (-150.0, -100.0),
        (-200.0, 85.0), (-240.0, -25.0), (-310.0, -15.0),
    ]
    # 5 UEs near NE capacity layer cell-2 that fall back cleanly to macro cell-3 when cell-2 sleeps
    cell2_coords = [
        (235.0, 95.0), (260.0, 110.0), (245.0, 75.0), (275.0, 90.0), (255.0, 55.0),
    ]
    # 10 UEs in cell-3's East/SE footprint
    cell3_coords = [
        (260.0, -60.0), (295.0, -45.0), (320.0, -90.0), (285.0, -110.0),
        (345.0, -55.0), (370.0, -85.0), (310.0, -25.0), (355.0, -15.0),
        (240.0, -75.0), (390.0, -105.0),
    ]
    ues: list[UeSpec] = []
    idx = 1
    for group_idx, coords in enumerate((cell1_coords, cell2_coords, cell3_coords)):
        for offset, (x_m, y_m) in enumerate(coords):
            snssai = "1-112233" if (offset % 4 == 0) else "1-010203"
            demand = 18.0 if snssai == "1-112233" else (48.0 if group_idx == 0 else 36.0)
            ues.append(
                UeSpec(
                    ue_id=f"ue-{idx:02d}",
                    x_m=x_m,
                    y_m=y_m,
                    demand_mbps=demand,
                    slice_snssai=snssai,
                )
            )
            idx += 1
    return ues


def _try_load_maveric_radp() -> dict[str, Any] | None:
    """Attempt dynamic import of LF Connectivity MAVERIC ``perform_attachment``."""
    try:
        cell_sel = importlib.import_module("radp.digital_twin.utils.cell_selection")
        perform_attachment = getattr(cell_sel, "perform_attachment")
    except Exception:
        return None
    return {
        "perform_attachment": perform_attachment,
    }


def _compute_rsrp_dbm(cell: CellSpec, ue: UeSpec) -> float:
    """Simplified 3.5 GHz log-distance pathloss (32.4 + 20*log10(f) + 31.5*log10(d)) + 3D sector antenna pattern."""
    dx = ue.x_m - cell.x_m
    dy = ue.y_m - cell.y_m
    d_2d = max(math.hypot(dx, dy), 12.0)

    # Simplified UMi-like NLOS log-distance propagation at 3.5 GHz
    fc_ghz = 3.5
    pl_db = 32.4 + 20.0 * math.log10(fc_ghz) + 31.5 * math.log10(d_2d)

    # Horizontal & vertical sector antenna attenuation
    bearing_deg = math.degrees(math.atan2(dy, dx))
    phi = _wrap_deg_180(bearing_deg - cell.azimuth_deg)
    a_h = min(12.0 * (phi / 65.0) ** 2, 25.0)

    h_bs, h_ue = 25.0, 1.5
    theta_deg = math.degrees(math.atan2(h_bs - h_ue, d_2d))
    a_v = min(12.0 * ((theta_deg - cell.tilt_deg) / 10.0) ** 2, 20.0)
    a_total = min(a_h + a_v, 25.0)

    g_max_dbi = 17.0
    re_power_offset_db = 24.0
    return cell.tx_power_dbm - re_power_offset_db + g_max_dbi - a_total - pl_db


class MavericRfTwin:
    """Multi-cell RF Digital Twin supporting LF MAVERIC ``radp`` with builtin 3GPP fallback."""

    def __init__(
        self,
        *,
        cells: dict[str, CellSpec] | None = None,
        ues: list[UeSpec] | None = None,
        prefer_builtin: bool = False,
        weak_cov_sla_pct: float = DEFAULT_WEAK_COV_SLA_PCT,
    ) -> None:
        self.base_cells = cells if cells is not None else default_cells()
        self.ues = ues if ues is not None else default_ues()
        self.weak_cov_sla_pct = weak_cov_sla_pct
        self._radp_symbols = None if prefer_builtin else _try_load_maveric_radp()
        self.backend = "maveric-radp" if self._radp_symbols is not None else "builtin-3gpp-rf"

    def evaluate(self, cells: dict[str, CellSpec] | None = None) -> RfEvaluation:
        active_cells = cells if cells is not None else self.base_cells
        if self.backend == "maveric-radp" and self._radp_symbols is not None:
            return self._evaluate_with_radp(active_cells)
        return self._evaluate_builtin(active_cells)

    def _evaluate_with_radp(self, cells: dict[str, CellSpec]) -> RfEvaluation:
        """Delegate UE cell selection & SINR calculation to MAVERIC ``perform_attachment`` when available."""
        try:
            import pandas as pd  # type: ignore
        except Exception:
            return self._evaluate_builtin(cells, backend_override="builtin-3gpp-rf")

        unlocked = [c for c in cells.values() if c.admin_state == "UNLOCKED"]
        if not unlocked:
            return self._evaluate_builtin(cells, backend_override="builtin-3gpp-rf")

        coord_to_ue = {(round(ue.x_m, 6), round(ue.y_m, 6)): ue for ue in self.ues}
        rows = []
        for ue in self.ues:
            for cell in unlocked:
                rows.append(
                    {
                        "lon": ue.x_m,
                        "lat": ue.y_m,
                        "cell_id": cell.cell_id,
                        "rxpower_dbm": _compute_rsrp_dbm(cell, ue),
                    }
                )
        ue_prediction_data = pd.DataFrame(rows)
        topology = pd.DataFrame(
            [
                {
                    "cell_id": cell.cell_id,
                    "cell_carrier_freq_mhz": 3500.0,
                }
                for cell in unlocked
            ]
        )
        perform_attachment = self._radp_symbols["perform_attachment"]
        attached_df = perform_attachment(ue_prediction_data, topology)
        attachments = []
        for _, row in attached_df.iterrows():
            loc_key = (round(float(row["loc_x"]), 6), round(float(row["loc_y"]), 6))
            ue_obj = coord_to_ue.get(loc_key)
            attachments.append(
                {
                    "ue_id": ue_obj.ue_id if ue_obj is not None else f"{loc_key[0]},{loc_key[1]}",
                    "cell_id": str(row.get("cell_id")),
                    "rsrp_dbm": float(row.get("rsrp_dbm", -130.0)),
                    "sinr_db": float(row.get("sinr_db", -10.0)),
                    "demand_mbps": ue_obj.demand_mbps if ue_obj is not None else 36.0,
                    "slice_snssai": ue_obj.slice_snssai if ue_obj is not None else "1-010203",
                }
            )
        return self._aggregate_kpis(cells, attachments, backend="maveric-radp")

    def _evaluate_builtin(
        self,
        cells: dict[str, CellSpec],
        *,
        backend_override: str | None = None,
    ) -> RfEvaluation:
        noise_dbm = -108.0
        noise_mw = 10.0 ** (noise_dbm / 10.0)
        unlocked = [c for c in cells.values() if c.admin_state in ("UNLOCKED", "SHUTTINGDOWN")]

        attachments: list[dict[str, Any]] = []
        for ue in self.ues:
            if not unlocked:
                attachments.append(
                    {
                        "ue_id": ue.ue_id,
                        "cell_id": None,
                        "rsrp_dbm": -140.0,
                        "sinr_db": -20.0,
                        "demand_mbps": ue.demand_mbps,
                        "slice_snssai": ue.slice_snssai,
                    }
                )
                continue
            per_cell = [(c.cell_id, _compute_rsrp_dbm(c, ue)) for c in unlocked]
            best_cid, best_rsrp = max(per_cell, key=lambda item: item[1])
            sig_mw = 10.0 ** (best_rsrp / 10.0)
            interf_mw = sum(
                10.0 ** (rsrp / 10.0)
                for cid, rsrp in per_cell
                if cid != best_cid
            )
            sinr_db = 10.0 * math.log10(sig_mw / max(interf_mw + noise_mw, 1e-18))
            attachments.append(
                {
                    "ue_id": ue.ue_id,
                    "cell_id": best_cid,
                    "rsrp_dbm": best_rsrp,
                    "sinr_db": sinr_db,
                    "demand_mbps": ue.demand_mbps,
                    "slice_snssai": ue.slice_snssai,
                }
            )
        return self._aggregate_kpis(
            cells,
            attachments,
            backend=backend_override or "builtin-3gpp-rf",
        )

    def _aggregate_kpis(
        self,
        cells: dict[str, CellSpec],
        attachments: list[dict[str, Any]],
        *,
        backend: str,
    ) -> RfEvaluation:
        ue_by_id = {u.ue_id: u for u in self.ues}
        sinrs = sorted(float(a["sinr_db"]) for a in attachments)
        weak_count = sum(
            1
            for a in attachments
            if a["cell_id"] is None
            or float(a["rsrp_dbm"]) < WEAK_RSRP_DBM
            or float(a["sinr_db"]) < WEAK_SINR_DB
        )
        weak_cov_pct = (100.0 * weak_count / len(attachments)) if attachments else 0.0
        mean_sinr_db = (sum(sinrs) / len(sinrs)) if sinrs else 0.0
        p10_idx = max(0, int(0.1 * max(len(sinrs) - 1, 0)))
        p10_sinr_db = sinrs[p10_idx] if sinrs else 0.0

        sla_violations: list[str] = []
        if weak_cov_pct > self.weak_cov_sla_pct:
            sla_violations.append(
                f"weak_coverage_pct={weak_cov_pct:.1f}%>{self.weak_cov_sla_pct:.1f}%"
            )
        if mean_sinr_db < DEFAULT_MIN_MEAN_SINR_DB:
            sla_violations.append(
                f"mean_sinr_db={mean_sinr_db:.1f}dB<{DEFAULT_MIN_MEAN_SINR_DB:.1f}dB"
            )

        # Group UEs per cell
        by_cell: dict[str, list[dict[str, Any]]] = {cid: [] for cid in cells}
        for att in attachments:
            cid = att.get("cell_id")
            if cid in by_cell:
                by_cell[cid].append(att)

        # Check overload before building final availability_status
        coverage_sla_ok = len(sla_violations) == 0
        cell_kpis: dict[str, CellKpi] = {}
        total_dl = 0.0

        for cid, cell in cells.items():
            attached = by_cell.get(cid, [])
            if cell.admin_state == "LOCKED":
                avail = "OFF_LINE" if coverage_sla_ok else "FAILED"
                cstate = "IDLE" if coverage_sla_ok else "INACTIVE"
                err = (
                    None
                    if coverage_sla_ok
                    else f"RF SLA breach after locking {cid}: {', '.join(sla_violations)}"
                )
                cell_kpis[cid] = CellKpi(
                    cell_id=cid,
                    admin_state=cell.admin_state,
                    rrm_policy_id=cell.rrm_policy_id,
                    tilt_deg=cell.tilt_deg,
                    operational_state="DISABLED",
                    availability_status=avail,
                    cell_state=cstate,
                    active_ues=0,
                    prb_used_pct=0,
                    mean_rsrp_dbm=-140.0,
                    mean_sinr_db=-20.0,
                    dl_thp_mbps=0.0,
                    ul_thp_mbps=0.0,
                    ran_latency_ms=0.0,
                    slices=(),
                    last_error=err,
                )
                continue

            n_ues = len(attached)
            c_rsrp = (
                sum(float(a["rsrp_dbm"]) for a in attached) / n_ues if n_ues else -95.0
            )
            c_sinr = (
                sum(float(a["sinr_db"]) for a in attached) / n_ues if n_ues else 12.0
            )
            sinr_lin = max(10.0 ** (c_sinr / 10.0), 0.1)
            spectral_eff = min(5.8, max(0.4, math.log2(1.0 + sinr_lin) * 0.75))
            cell_cap_mbps = cell.bandwidth_mhz * spectral_eff * 3.0

            # Calculate PRB load & throughput per slice (1-010203 eMBB, 1-112233 URLLC/protected)
            slice_specs = []
            total_demand = sum(
                float(a.get("demand_mbps") or ue_by_id[a["ue_id"]].demand_mbps)
                for a in attached
            )
            prb_used_pct = min(100, int(round(100.0 * total_demand / max(cell_cap_mbps, 1.0))))
            if n_ues > 0 and prb_used_pct == 0:
                prb_used_pct = max(4, n_ues * 3)
            congestion_factor = 1.0 if prb_used_pct <= 85 else max(0.2, 85.0 / prb_used_pct)
            base_latency = 1.8 + 0.04 * prb_used_pct + (6.5 if prb_used_pct >= 95 else 0.0)

            cell_dl = 0.0
            cell_ul = 0.0
            for snssai, lat_bias in (("1-010203", 1.2), ("1-112233", 0.0)):
                s_ues = [
                    a
                    for a in attached
                    if (a.get("slice_snssai") or ue_by_id[a["ue_id"]].slice_snssai) == snssai
                ]
                s_count = len(s_ues)
                s_demand = sum(
                    float(a.get("demand_mbps") or ue_by_id[a["ue_id"]].demand_mbps)
                    for a in s_ues
                )
                s_dl = s_demand * congestion_factor if s_count else (12.0 if snssai == "1-112233" else 40.0)
                s_ul = s_dl * 0.22
                s_prb = min(
                    100,
                    int(round(100.0 * s_demand / max(cell_cap_mbps, 1.0))) if s_count else 2,
                )
                s_lat = base_latency + lat_bias + (5.0 if not coverage_sla_ok else 0.0)
                cell_dl += s_dl
                cell_ul += s_ul
                slice_specs.append(
                    SliceKpi(
                        snssai=snssai,
                        dl_thp_mbps=round(s_dl, 1),
                        ul_thp_mbps=round(s_ul, 1),
                        ran_latency_ms=round(s_lat, 1),
                        prb_used_pct=s_prb,
                        active_ues=s_count,
                    )
                )

            degraded = (not coverage_sla_ok) or prb_used_pct >= 95 or base_latency > DEFAULT_MAX_LATENCY_MS
            avail = "DEGRADED" if degraded else "IN_SERVICE"
            total_dl += cell_dl
            cell_kpis[cid] = CellKpi(
                cell_id=cid,
                admin_state=cell.admin_state,
                rrm_policy_id=cell.rrm_policy_id,
                tilt_deg=cell.tilt_deg,
                operational_state="ENABLED",
                availability_status=avail,
                cell_state="ACTIVE",
                active_ues=n_ues,
                prb_used_pct=prb_used_pct,
                mean_rsrp_dbm=round(c_rsrp, 2),
                mean_sinr_db=round(c_sinr, 2),
                dl_thp_mbps=round(cell_dl, 1),
                ul_thp_mbps=round(cell_ul, 1),
                ran_latency_ms=round(base_latency, 1),
                slices=tuple(slice_specs),
                last_error=(
                    None
                    if not degraded
                    else f"RF degradation on {cid}: prb={prb_used_pct}%, cov_ok={coverage_sla_ok}"
                ),
            )

        return RfEvaluation(
            backend=backend,
            cells=cell_kpis,
            weak_coverage_pct=weak_cov_pct,
            mean_sinr_db=mean_sinr_db,
            p10_sinr_db=p10_sinr_db,
            total_dl_thp_mbps=total_dl,
            coverage_sla_ok=coverage_sla_ok,
            sla_violations=tuple(sla_violations),
            ue_attachments=tuple(attachments),
        )


class _UnixNdjsonHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        srv: MavericSouthboundServer = self.server  # type: ignore[assignment]
        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            line = raw.decode("utf-8").strip()
            if not line:
                continue
            reply = srv.handle_wire_message(json.loads(line))
            payload = (json.dumps(reply, separators=(",", ":")) + "\n").encode("utf-8")
            self.wfile.write(payload)
            self.wfile.flush()


class MavericSouthboundServer(socketserver.ThreadingUnixStreamServer):
    """AF_UNIX NDJSON two-phase southbound server for ``o1-netconfd-rs --southbound-sock``."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        sock_path: str | Path,
        twin: MavericRfTwin | None = None,
        *,
        fail_apply_on_sla_breach: bool = False,
    ) -> None:
        self.sock_path = Path(sock_path)
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists():
            self.sock_path.unlink()
        self.twin = twin if twin is not None else MavericRfTwin()
        self.fail_apply_on_sla_breach = fail_apply_on_sla_breach
        self._lock = threading.Lock()
        self.cells: dict[str, CellSpec] = dict(self.twin.base_cells)
        self.last_evaluation: RfEvaluation = self.twin.evaluate(self.cells)
        self.aborted_txs: list[tuple[str, str]] = []
        self.tx_log: list[dict[str, Any]] = []
        self._thread: threading.Thread | None = None
        super().__init__(str(self.sock_path), _UnixNdjsonHandler)

    def start_background(self) -> MavericSouthboundServer:
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
                name="maveric-southbound-unix",
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass

    def __enter__(self) -> MavericSouthboundServer:
        return self.start_background()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _validate_request(self, req: dict[str, Any]) -> str | None:
        for item in req.get("changes", []):
            kind = item.get("kind")
            cid = str(item.get("id", "")).strip()
            if not cid:
                return "Missing managed object id in southbound change"
            admin = item.get("administrative_state")
            if admin is not None and admin not in VALID_ADMIN_STATES:
                return f"Invalid administrativeState '{admin}' for '{cid}'"
            policy = item.get("rrm_policy_id")
            if policy is not None:
                tilt = parse_tilt_deg(policy, default=6.0)
                if not (0.0 <= tilt <= 25.0):
                    return (
                        f"Antenna tilt {tilt} deg in rrmPolicyId '{policy}' for '{cid}' "
                        f"outside safe RF bounds [0.0, 25.0]"
                    )
            if kind not in ("NRCellDU", "NRCellCU", "GNBCUCPFunction", "GNBCUUPFunction"):
                return f"Unsupported ManagedFunctionKind '{kind}' in MAVERIC twin"
        return None

    def handle_wire_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        phase = msg.get("phase")
        with self._lock:
            if phase == "validate":
                req = msg.get("request", {})
                err = self._validate_request(req)
                self.tx_log.append(
                    {
                        "phase": "validate",
                        "tx_id": req.get("tx_id"),
                        "ok": err is None,
                        "error": err,
                    }
                )
                return {"ok": err is None, "error": err, "operational": []}

            if phase == "apply":
                req = msg.get("request", {})
                err = self._validate_request(req)
                if err is not None:
                    self.tx_log.append(
                        {"phase": "apply", "tx_id": req.get("tx_id"), "ok": False, "error": err}
                    )
                    return {"ok": False, "error": err, "operational": []}

                updated = dict(self.cells)
                for item in req.get("changes", []):
                    if item.get("kind") != "NRCellDU":
                        continue
                    cid = str(item["id"])
                    existing = updated.get(cid)
                    if existing is None:
                        existing = CellSpec(
                            cell_id=cid,
                            x_m=150.0,
                            y_m=0.0,
                            azimuth_deg=0.0,
                        )
                    updated[cid] = existing.with_update(
                        admin_state=item.get("administrative_state"),
                        rrm_policy_id=item.get("rrm_policy_id"),
                    )

                self.cells = updated
                evaluation = self.twin.evaluate(self.cells)
                self.last_evaluation = evaluation

                if self.fail_apply_on_sla_breach and not evaluation.coverage_sla_ok:
                    sla_err = (
                        "MAVERIC RF SLA violation: " + "; ".join(evaluation.sla_violations)
                    )
                    self.tx_log.append(
                        {
                            "phase": "apply",
                            "tx_id": req.get("tx_id"),
                            "ok": False,
                            "error": sla_err,
                            "weak_coverage_pct": evaluation.weak_coverage_pct,
                        }
                    )
                    return {"ok": False, "error": sla_err, "operational": []}

                op_entries = [
                    kpi.to_wire_operational_entry() for kpi in evaluation.cells.values()
                ]
                self.tx_log.append(
                    {
                        "phase": "apply",
                        "tx_id": req.get("tx_id"),
                        "ok": True,
                        "coverage_sla_ok": evaluation.coverage_sla_ok,
                        "weak_coverage_pct": evaluation.weak_coverage_pct,
                    }
                )
                return {"ok": True, "error": None, "operational": op_entries}

            if phase == "abort":
                tx_id = str(msg.get("tx_id", ""))
                reason = str(msg.get("reason", ""))
                self.aborted_txs.append((tx_id, reason))
                self.tx_log.append({"phase": "abort", "tx_id": tx_id, "reason": reason})
                return {"ok": True, "error": None, "operational": []}

            return {
                "ok": False,
                "error": f"Unknown southbound phase: {phase!r}",
                "operational": [],
            }
