"""Real LF Connectivity MAVERIC BayesianDigitalTwin (GP) RF Twin Adapter.

Bridges ``maveric_rf_twin``'s ``CellSpec`` / ``UeSpec`` / ``RfEvaluation``
domain model to LF Connectivity MAVERIC's actual Gaussian-Process RF Digital
Twin (``radp.digital_twin.rf.bayesian.bayesian_engine.BayesianDigitalTwin``)
and cell-selection engine (``radp.digital_twin.utils.cell_selection.perform_attachment``).

When MAVERIC (``radp``) or its ML stack (``torch``, ``gpytorch``, ``pandas``)
is not installed in the active Python environment, ``MAVERIC_BDT_AVAILABLE``
evaluates to ``False`` so standard-library CI and the builtin 3GPP fallback in
``maveric_rf_twin.py`` continue to run cleanly without optional dependencies.
"""
from __future__ import annotations

import importlib
import math
from typing import TYPE_CHECKING, Any, Sequence

from maveric_rf_twin import (
    DEFAULT_WEAK_COV_SLA_PCT,
    CellSpec,
    MavericRfTwin,
    RfEvaluation,
    UeSpec,
    _compute_rsrp_dbm,
    default_cells,
    default_ues,
)

if TYPE_CHECKING:  # pragma: no cover
    import pandas as pd

# Reference origin matching MAVERIC's sample topology coordinates (Tokyo area)
# and GISTools.OneDegree (Earth radius 6378.1 km).
DEFAULT_ORIGIN_LAT = 35.690555
DEFAULT_ORIGIN_LON = 139.691940
EARTH_RADIUS_M = 6_378_100.0
METERS_PER_DEG_LAT = EARTH_RADIUS_M * math.pi / 180.0
DEFAULT_CARRIER_FREQ_MHZ = 3500.0
DEFAULT_HTX_M = 25.0
DEFAULT_HRX_M = 1.5

DEFAULT_TRAINING_TILTS_DEG: tuple[float, ...] = (2.0, 6.0, 10.0, 14.0, 18.0, 22.0)
DEFAULT_TRAINING_PWR_DELTAS_DB: tuple[float, ...] = (-3.0, 0.0, 3.0)

# Exact MAVERIC column names from radp/digital_twin/utils/constants.py
TOPOLOGY_COLUMNS: tuple[str, ...] = (
    "cell_id",
    "cell_lat",
    "cell_lon",
    "cell_az_deg",
    "cell_el_deg",
    "cell_txpwr_dbm",
    "cell_carrier_freq_mhz",
    "hTx",
    "hRx",
)

TRAINING_COLUMNS: tuple[str, ...] = (
    "cell_id",
    "ue_id",
    "lon",
    "lat",
    "loc_x",
    "loc_y",
    "cell_el_deg",
    "cell_txpwr_dbm",
    "rxpower_dbm",
)

BDT_FEATURE_COLUMNS: tuple[str, ...] = (
    "cell_el_deg",
    "cell_txpwr_dbm",
    "log_distance",
    "relative_bearing",
)
BDT_TARGET_COLUMN = "rxpower_dbm"

# Normalization bounds for MAVERIC BayesianDigitalTwin (MinMax scaling).
BDT_X_MIN: dict[str, float] = {
    "cell_el_deg": 0.0,
    "cell_txpwr_dbm": 20.0,
    "log_distance": 2.0,
    "relative_bearing": 0.0,
}
BDT_X_MAX: dict[str, float] = {
    "cell_el_deg": 25.0,
    "cell_txpwr_dbm": 50.0,
    "log_distance": 8.0,
    "relative_bearing": 360.0,
}


def _try_load_maveric_bdt() -> dict[str, Any] | None:
    """Dynamically check and import MAVERIC BDT and its ML dependencies."""
    try:
        pd_mod = importlib.import_module("pandas")
        np_mod = importlib.import_module("numpy")
        torch_mod = importlib.import_module("torch")
        gpytorch_mod = importlib.import_module("gpytorch")
        bayes_mod = importlib.import_module("radp.digital_twin.rf.bayesian.bayesian_engine")
        cell_sel_mod = importlib.import_module("radp.digital_twin.utils.cell_selection")
        bdt_cls = getattr(bayes_mod, "BayesianDigitalTwin")
        perform_attachment_fn = getattr(cell_sel_mod, "perform_attachment")
    except Exception:
        return None
    return {
        "pandas": pd_mod,
        "numpy": np_mod,
        "torch": torch_mod,
        "gpytorch": gpytorch_mod,
        "BayesianDigitalTwin": bdt_cls,
        "perform_attachment": perform_attachment_fn,
    }


MAVERIC_BDT_AVAILABLE: bool = _try_load_maveric_bdt() is not None


def xy_m_to_latlon(
    x_m: float,
    y_m: float,
    *,
    origin_lat: float = DEFAULT_ORIGIN_LAT,
    origin_lon: float = DEFAULT_ORIGIN_LON,
) -> tuple[float, float]:
    """Convert local Cartesian ``(x_m, y_m)`` meters to ``(lat, lon)`` degrees."""
    lat = origin_lat + (y_m / METERS_PER_DEG_LAT)
    meters_per_deg_lon = METERS_PER_DEG_LAT * math.cos(math.radians(origin_lat))
    lon = origin_lon + (x_m / meters_per_deg_lon)
    return lat, lon


def latlon_to_xy_m(
    lat: float,
    lon: float,
    *,
    origin_lat: float = DEFAULT_ORIGIN_LAT,
    origin_lon: float = DEFAULT_ORIGIN_LON,
) -> tuple[float, float]:
    """Convert ``(lat, lon)`` degrees back to local Cartesian ``(x_m, y_m)`` meters."""
    y_m = (lat - origin_lat) * METERS_PER_DEG_LAT
    meters_per_deg_lon = METERS_PER_DEG_LAT * math.cos(math.radians(origin_lat))
    x_m = (lon - origin_lon) * meters_per_deg_lon
    return x_m, y_m


def build_maveric_topology_rows(
    cells: dict[str, CellSpec],
    *,
    carrier_freq_mhz: float = DEFAULT_CARRIER_FREQ_MHZ,
) -> list[dict[str, Any]]:
    """Build MAVERIC-schema topology rows from ``CellSpec`` instances."""
    rows: list[dict[str, Any]] = []
    for cell in cells.values():
        cell_lat, cell_lon = xy_m_to_latlon(cell.x_m, cell.y_m)
        rows.append(
            {
                "cell_id": cell.cell_id,
                "cell_lat": cell_lat,
                "cell_lon": cell_lon,
                "cell_az_deg": float(cell.azimuth_deg % 360.0),
                "cell_el_deg": float(cell.tilt_deg),
                "cell_txpwr_dbm": float(cell.tx_power_dbm),
                "cell_carrier_freq_mhz": float(carrier_freq_mhz),
                "hTx": DEFAULT_HTX_M,
                "hRx": DEFAULT_HRX_M,
            }
        )
    return rows


def build_maveric_topology_df(
    cells: dict[str, CellSpec],
    *,
    carrier_freq_mhz: float = DEFAULT_CARRIER_FREQ_MHZ,
) -> pd.DataFrame:
    """Build a ``pandas.DataFrame`` matching MAVERIC's topology schema."""
    import pandas as pd  # type: ignore[import-untyped]

    rows = build_maveric_topology_rows(cells, carrier_freq_mhz=carrier_freq_mhz)
    return pd.DataFrame(rows, columns=list(TOPOLOGY_COLUMNS))


def build_maveric_training_rows(
    cells: dict[str, CellSpec],
    ues: Sequence[UeSpec],
    *,
    tilts_deg: Sequence[float] = DEFAULT_TRAINING_TILTS_DEG,
    tx_power_deltas_db: Sequence[float] = DEFAULT_TRAINING_PWR_DELTAS_DB,
) -> list[dict[str, Any]]:
    """Generate deterministic synthetic UE measurement rows across tilt and power sweeps."""
    rows: list[dict[str, Any]] = []
    for cell in cells.values():
        for tilt_deg in tilts_deg:
            for pwr_delta_db in tx_power_deltas_db:
                tx_pwr = float(cell.tx_power_dbm) + float(pwr_delta_db)
                cfg_cell = CellSpec(
                    cell_id=cell.cell_id,
                    x_m=cell.x_m,
                    y_m=cell.y_m,
                    azimuth_deg=cell.azimuth_deg,
                    tx_power_dbm=tx_pwr,
                    bandwidth_mhz=cell.bandwidth_mhz,
                    admin_state="UNLOCKED",
                    rrm_policy_id=f"train-tilt={tilt_deg:g}",
                    tilt_deg=float(tilt_deg),
                )
                for ue in ues:
                    ue_lat, ue_lon = xy_m_to_latlon(ue.x_m, ue.y_m)
                    rows.append(
                        {
                            "cell_id": cell.cell_id,
                            "ue_id": ue.ue_id,
                            "lon": ue_lon,
                            "lat": ue_lat,
                            "loc_x": ue_lon,
                            "loc_y": ue_lat,
                            "cell_el_deg": float(tilt_deg),
                            "cell_txpwr_dbm": tx_pwr,
                            "rxpower_dbm": float(_compute_rsrp_dbm(cfg_cell, ue)),
                        }
                    )
    return rows


def build_maveric_training_df(
    cells: dict[str, CellSpec],
    ues: Sequence[UeSpec],
    *,
    tilts_deg: Sequence[float] = DEFAULT_TRAINING_TILTS_DEG,
    tx_power_deltas_db: Sequence[float] = DEFAULT_TRAINING_PWR_DELTAS_DB,
) -> pd.DataFrame:
    """Build a ``pandas.DataFrame`` matching MAVERIC's BDT training schema."""
    import pandas as pd  # type: ignore[import-untyped]

    rows = build_maveric_training_rows(
        cells,
        ues,
        tilts_deg=tilts_deg,
        tx_power_deltas_db=tx_power_deltas_db,
    )
    return pd.DataFrame(rows, columns=list(TRAINING_COLUMNS))


class MavericBayesianRfTwin:
    """Per-cell Gaussian Process RF Digital Twin backed by MAVERIC ``BayesianDigitalTwin``."""

    backend: str = "maveric-bdt"

    def __init__(
        self,
        *,
        cells: dict[str, CellSpec] | None = None,
        ues: list[UeSpec] | None = None,
        weak_cov_sla_pct: float = DEFAULT_WEAK_COV_SLA_PCT,
        training_df: pd.DataFrame | None = None,
        topology_df: pd.DataFrame | None = None,
        maxiter: int = 50,
        lr: float = 0.08,
        stopping_threshold: float = 1e-4,
        seed: int = 42,
    ) -> None:
        deps = _try_load_maveric_bdt()
        if deps is None:
            raise ImportError(
                "MAVERIC BayesianDigitalTwin requires radp, pandas, torch, and gpytorch."
            )
        self._deps = deps
        self.base_cells = cells if cells is not None else default_cells()
        self.ues = ues if ues is not None else default_ues()
        self.weak_cov_sla_pct = weak_cov_sla_pct
        self._kpi_helper = MavericRfTwin(
            cells=self.base_cells,
            ues=self.ues,
            prefer_builtin=True,
            weak_cov_sla_pct=weak_cov_sla_pct,
        )

        pd_mod = deps["pandas"]
        np_mod = deps["numpy"]
        torch_mod = deps["torch"]
        bdt_cls = deps["BayesianDigitalTwin"]

        torch_mod.manual_seed(seed)
        np_mod.random.seed(seed)

        self.topology_df = (
            topology_df.reset_index(drop=True).copy()
            if topology_df is not None
            else build_maveric_topology_df(self.base_cells)
        )
        raw_training_df = (
            training_df.reset_index(drop=True).copy()
            if training_df is not None
            else build_maveric_training_df(self.base_cells, self.ues)
        )

        per_cell_training: dict[str, pd.DataFrame] = bdt_cls.preprocess_ue_training_data(
            raw_training_df,
            self.topology_df.copy(),
        )

        self._models: dict[str, Any] = {}
        self.training_losses: dict[str, list[float]] = {}
        for cell_id, cell_df in per_cell_training.items():
            clean_df = cell_df.reset_index(drop=True)
            model = bdt_cls(
                data_in=[clean_df],
                x_columns=list(BDT_FEATURE_COLUMNS),
                y_columns=[BDT_TARGET_COLUMN],
                x_max=dict(BDT_X_MAX),
                x_min=dict(BDT_X_MIN),
            )
            losses = model.train_distributed_gpmodel(
                maxiter=maxiter,
                lr=lr,
                stopping_threshold=stopping_threshold,
            )
            self._models[str(cell_id)] = model
            self.training_losses[str(cell_id)] = [float(x) for x in losses]

        # Precompute UE lookup keyed by rounded (lon, lat) for exact attachment mapping.
        self._coord_to_ues: dict[tuple[float, float], list[UeSpec]] = {}
        for ue in self.ues:
            ue_lat, ue_lon = xy_m_to_latlon(ue.x_m, ue.y_m)
            key = (round(ue_lon, 7), round(ue_lat, 7))
            self._coord_to_ues.setdefault(key, []).append(ue)

        self.last_prediction_stddevs: dict[str, list[float]] = {}
        # Ensure pd_mod stays referenced for static tooling.
        _ = pd_mod

    def evaluate(self, cells: dict[str, CellSpec] | None = None) -> RfEvaluation:
        """Predict per-UE Rx power with cached GP models and attach via MAVERIC."""
        active_cells = cells if cells is not None else self.base_cells
        unlocked = [
            c
            for c in active_cells.values()
            if c.admin_state in ("UNLOCKED", "SHUTTINGDOWN")
        ]

        if not unlocked:
            self.last_prediction_stddevs = {}
            attachments = [
                {
                    "ue_id": ue.ue_id,
                    "cell_id": None,
                    "rsrp_dbm": -140.0,
                    "sinr_db": -20.0,
                    "demand_mbps": ue.demand_mbps,
                    "slice_snssai": ue.slice_snssai,
                }
                for ue in self.ues
            ]
            return self._kpi_helper._aggregate_kpis(
                active_cells,
                attachments,
                backend=self.backend,
            )

        pd_mod = self._deps["pandas"]
        bdt_cls = self._deps["BayesianDigitalTwin"]
        perform_attachment = self._deps["perform_attachment"]

        unlocked_map = {c.cell_id: c for c in unlocked}
        topo_df = build_maveric_topology_df(unlocked_map)
        config_df = pd_mod.DataFrame(
            [
                {
                    "cell_id": c.cell_id,
                    "cell_el_deg": float(c.tilt_deg),
                    "cell_txpwr_dbm": float(c.tx_power_dbm),
                }
                for c in unlocked
            ]
        )

        pred_rows: list[dict[str, Any]] = []
        for c in unlocked:
            for ue in self.ues:
                ue_lat, ue_lon = xy_m_to_latlon(ue.x_m, ue.y_m)
                pred_rows.append(
                    {
                        "cell_id": c.cell_id,
                        "lon": ue_lon,
                        "lat": ue_lat,
                        "cell_txpwr_dbm": float(c.tx_power_dbm),
                    }
                )
        ue_data_df = pd_mod.DataFrame(pred_rows)

        per_cell_pred: dict[str, pd.DataFrame] = bdt_cls.preprocess_ue_prediction_data(
            ue_data_df,
            config_df.copy(),
            topo_df.copy(),
        )

        predicted_frames: list[pd.DataFrame] = []
        stddevs_by_cell: dict[str, list[float]] = {}
        stddev_lookup: dict[tuple[str, float, float], float] = {}

        for cell_id, pred_df in per_cell_pred.items():
            clean_pred_df = pred_df.reset_index(drop=True)
            model = self._models.get(cell_id)
            if model is not None:
                _, pred_stds = model.predict_distributed_gpmodel(
                    prediction_dfs=[clean_pred_df]
                )
                stds = [float(s) for s in pred_stds[0]]
            else:
                # Graceful fallback if an unmodeled cell_id is introduced dynamically.
                cell_obj = unlocked_map[cell_id]
                fallback_rsrp = []
                for _, prow in clean_pred_df.iterrows():
                    key = (round(float(prow["loc_x"]), 7), round(float(prow["loc_y"]), 7))
                    ue_candidates = self._coord_to_ues.get(key)
                    ue_obj = ue_candidates[0] if ue_candidates else UeSpec("ue", 0.0, 0.0, 36.0, "1-010203")
                    fallback_rsrp.append(_compute_rsrp_dbm(cell_obj, ue_obj))
                clean_pred_df[BDT_TARGET_COLUMN] = fallback_rsrp
                clean_pred_df["rxpower_stddev_dbm"] = 0.0
                stds = [0.0] * len(clean_pred_df)

            stddevs_by_cell[cell_id] = stds
            for idx, prow in clean_pred_df.iterrows():
                loc_key = (round(float(prow["loc_x"]), 7), round(float(prow["loc_y"]), 7))
                stddev_lookup[(cell_id, loc_key[0], loc_key[1])] = float(
                    prow.get("rxpower_stddev_dbm", 0.0)
                )
            predicted_frames.append(clean_pred_df)

        self.last_prediction_stddevs = stddevs_by_cell
        combined_pred_df = pd_mod.concat(predicted_frames, ignore_index=True)
        attached_df = perform_attachment(combined_pred_df, topo_df)

        attachments: list[dict[str, Any]] = []
        for _, row in attached_df.iterrows():
            loc_key = (round(float(row["loc_x"]), 7), round(float(row["loc_y"]), 7))
            cid = str(row["cell_id"])
            rsrp_dbm = float(row["rsrp_dbm"])
            sinr_db = float(row["sinr_db"])
            stddev_dbm = stddev_lookup.get((cid, loc_key[0], loc_key[1]), 0.0)
            matched_ues = self._coord_to_ues.get(loc_key)
            if not matched_ues:
                attachments.append(
                    {
                        "ue_id": f"{loc_key[0]},{loc_key[1]}",
                        "cell_id": cid,
                        "rsrp_dbm": rsrp_dbm,
                        "sinr_db": sinr_db,
                        "rxpower_stddev_dbm": stddev_dbm,
                        "demand_mbps": 36.0,
                        "slice_snssai": "1-010203",
                    }
                )
                continue
            for ue_obj in matched_ues:
                attachments.append(
                    {
                        "ue_id": ue_obj.ue_id,
                        "cell_id": cid,
                        "rsrp_dbm": rsrp_dbm,
                        "sinr_db": sinr_db,
                        "rxpower_stddev_dbm": stddev_dbm,
                        "demand_mbps": ue_obj.demand_mbps,
                        "slice_snssai": ue_obj.slice_snssai,
                    }
                )

        return self._kpi_helper._aggregate_kpis(
            active_cells,
            attachments,
            backend=self.backend,
        )
