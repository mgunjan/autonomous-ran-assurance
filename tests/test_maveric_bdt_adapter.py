"""Tests for MAVERIC BayesianDigitalTwin (GP) RF Twin adapter."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from maveric_bdt_adapter import (  # noqa: E402
    MAVERIC_BDT_AVAILABLE,
    TOPOLOGY_COLUMNS,
    TRAINING_COLUMNS,
    MavericBayesianRfTwin,
    build_maveric_topology_df,
    build_maveric_topology_rows,
    build_maveric_training_df,
    build_maveric_training_rows,
    latlon_to_xy_m,
    xy_m_to_latlon,
)
from maveric_rf_twin import (  # noqa: E402
    MavericSouthboundServer,
    default_cells,
    default_ues,
)

PANDAS_AVAILABLE = importlib.util.find_spec("pandas") is not None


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


class TestMavericBdtSchemaBuilders(unittest.TestCase):
    def test_availability_flag_is_boolean(self) -> None:
        self.assertIsInstance(MAVERIC_BDT_AVAILABLE, bool)

    def test_coordinate_roundtrip_and_determinism(self) -> None:
        for x_m, y_m in ((0.0, 0.0), (180.0, 70.0), (-310.0, -15.0), (390.0, -105.0)):
            lat, lon = xy_m_to_latlon(x_m, y_m)
            rx, ry = latlon_to_xy_m(lat, lon)
            self.assertAlmostEqual(rx, x_m, places=6)
            self.assertAlmostEqual(ry, y_m, places=6)

    def test_topology_rows_match_exact_maveric_schema(self) -> None:
        cells = default_cells()
        rows = build_maveric_topology_rows(cells)
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertEqual(tuple(row.keys()), TOPOLOGY_COLUMNS)
        by_id = {r["cell_id"]: r for r in rows}
        self.assertEqual(set(by_id), {"cell-1", "cell-2", "cell-3"})
        self.assertEqual(by_id["cell-1"]["cell_az_deg"], 180.0)
        self.assertEqual(by_id["cell-1"]["cell_el_deg"], 6.0)
        self.assertEqual(by_id["cell-1"]["cell_txpwr_dbm"], 43.0)
        self.assertEqual(by_id["cell-1"]["cell_carrier_freq_mhz"], 3500.0)
        # Negative azimuth wraps cleanly into [0, 360)
        self.assertEqual(by_id["cell-3"]["cell_az_deg"], 345.0)

    def test_training_rows_sweep_tilts_and_power_deterministically(self) -> None:
        cells = default_cells()
        ues = default_ues()
        rows_a = build_maveric_training_rows(
            cells,
            ues,
            tilts_deg=(2.0, 6.0, 18.0),
            tx_power_deltas_db=(-3.0, 3.0),
        )
        rows_b = build_maveric_training_rows(
            cells,
            ues,
            tilts_deg=(2.0, 6.0, 18.0),
            tx_power_deltas_db=(-3.0, 3.0),
        )
        self.assertEqual(rows_a, rows_b)
        self.assertEqual(len(rows_a), len(cells) * len(ues) * 3 * 2)
        self.assertEqual(tuple(rows_a[0].keys()), TRAINING_COLUMNS)

        # Higher Tx power yields +6 dB higher rxpower_dbm for the same UE & tilt
        c1_ue1_t6 = [
            r
            for r in rows_a
            if r["cell_id"] == "cell-1" and r["ue_id"] == "ue-01" and r["cell_el_deg"] == 6.0
        ]
        self.assertEqual(len(c1_ue1_t6), 2)
        low_pwr, high_pwr = sorted(c1_ue1_t6, key=lambda r: r["cell_txpwr_dbm"])
        self.assertAlmostEqual(high_pwr["rxpower_dbm"] - low_pwr["rxpower_dbm"], 6.0, places=6)

        # Heavy downtilt (18 deg) reduces far-UE (ue-15 at 310m) rxpower vs baseline (6 deg)
        c1_ue15_p40 = {
            r["cell_el_deg"]: r["rxpower_dbm"]
            for r in rows_a
            if r["cell_id"] == "cell-1" and r["ue_id"] == "ue-15" and r["cell_txpwr_dbm"] == 40.0
        }
        self.assertGreater(c1_ue15_p40[6.0], c1_ue15_p40[18.0])

    def test_raises_clear_import_error_when_maveric_unavailable(self) -> None:
        with mock.patch("maveric_bdt_adapter._try_load_maveric_bdt", return_value=None):
            with self.assertRaises(ImportError) as ctx:
                MavericBayesianRfTwin()
            self.assertIn("BayesianDigitalTwin", str(ctx.exception))

    @unittest.skipUnless(PANDAS_AVAILABLE, "Requires pandas")
    def test_dataframe_builders_schema_and_empty_cells(self) -> None:
        cells = default_cells()
        ues = default_ues()
        topo_df = build_maveric_topology_df(cells)
        self.assertEqual(tuple(topo_df.columns), TOPOLOGY_COLUMNS)
        self.assertEqual(len(topo_df), 3)

        train_df = build_maveric_training_df(
            cells,
            ues,
            tilts_deg=(6.0, 12.0),
            tx_power_deltas_db=(0.0,),
        )
        self.assertEqual(tuple(train_df.columns), TRAINING_COLUMNS)
        self.assertEqual(len(train_df), len(cells) * len(ues) * 2)

        empty_topo = build_maveric_topology_df({})
        self.assertEqual(tuple(empty_topo.columns), TOPOLOGY_COLUMNS)
        self.assertEqual(len(empty_topo), 0)

    def test_adapter_training_caching_evaluation_and_all_locked_with_fake_bdt(self) -> None:
        class _FakeRow(dict):
            def __getattr__(self, name: str):
                try:
                    return self[name]
                except KeyError as exc:
                    raise AttributeError(name) from exc

        class _FakeDf:
            def __init__(self, data=None, columns=None):
                if isinstance(data, list):
                    self._rows = [dict(r) for r in data]
                else:
                    self._rows = []
                if columns is not None:
                    self.columns = list(columns)
                elif self._rows:
                    self.columns = list(self._rows[0].keys())
                else:
                    self.columns = []

            def copy(self):
                return _FakeDf(self._rows, columns=self.columns)

            def reset_index(self, drop: bool = True):
                return self

            def __setitem__(self, key: str, values) -> None:
                if key not in self.columns:
                    self.columns.append(key)
                for row, val in zip(self._rows, values):
                    row[key] = val

            def iterrows(self):
                for idx, row in enumerate(self._rows):
                    yield idx, _FakeRow(row)

        class _FakePd:
            DataFrame = _FakeDf

            @staticmethod
            def concat(dfs, ignore_index: bool = True):
                rows = []
                cols = []
                for df in dfs:
                    for c in df.columns:
                        if c not in cols:
                            cols.append(c)
                    rows.extend(df._rows)
                return _FakeDf(rows, columns=cols)

        class _FakeTorch:
            @staticmethod
            def manual_seed(seed: int) -> None:
                _ = seed

        class _FakeRandom:
            @staticmethod
            def seed(seed: int) -> None:
                _ = seed

        class _FakeNp:
            random = _FakeRandom()

        train_calls: list[str] = []
        predict_calls: list[str] = []

        class _FakeBdt:
            def __init__(self, data_in, x_columns, y_columns, x_max=None, x_min=None):
                self.cell_id = data_in[0]._rows[0]["cell_id"]
                self.x_columns = list(x_columns)
                self.y_columns = list(y_columns)

            @staticmethod
            def preprocess_ue_training_data(ue_training_data_df, topology_df):
                grouped = {}
                for row in ue_training_data_df._rows:
                    r = dict(row)
                    r.setdefault("loc_x", r["lon"])
                    r.setdefault("loc_y", r["lat"])
                    r["log_distance"] = 4.5
                    r["relative_bearing"] = 10.0
                    grouped.setdefault(r["cell_id"], []).append(r)
                return {cid: _FakeDf(rows) for cid, rows in grouped.items()}

            @staticmethod
            def preprocess_ue_prediction_data(ue_data_df, config_df, topology_df):
                el_by_cid = {r["cell_id"]: r["cell_el_deg"] for r in config_df._rows}
                grouped = {}
                for row in ue_data_df._rows:
                    r = dict(row)
                    r["loc_x"] = r["lon"]
                    r["loc_y"] = r["lat"]
                    r["cell_el_deg"] = el_by_cid[r["cell_id"]]
                    r["log_distance"] = 4.5
                    r["relative_bearing"] = 10.0
                    grouped.setdefault(r["cell_id"], []).append(r)
                return {cid: _FakeDf(rows) for cid, rows in grouped.items()}

            def train_distributed_gpmodel(self, maxiter=50, lr=0.08, stopping_threshold=1e-4):
                train_calls.append(self.cell_id)
                return [1.0, 0.5]

            def predict_distributed_gpmodel(self, prediction_dfs):
                predict_calls.append(self.cell_id)
                df = prediction_dfs[0]
                means = []
                stds = []
                for row in df._rows:
                    tilt_penalty = max(0.0, float(row["cell_el_deg"]) - 6.0) * 2.0
                    rsrp = (-82.0 if self.cell_id == "cell-1" else -90.0) - tilt_penalty
                    means.append(rsrp)
                    stds.append(1.25)
                df["rxpower_dbm"] = means
                df["rxpower_stddev_dbm"] = stds
                return [means], [stds]

        def _fake_perform_attachment(ue_prediction_data, topology):
            by_loc = {}
            for row in ue_prediction_data._rows:
                key = (row["loc_x"], row["loc_y"])
                by_loc.setdefault(key, []).append((row["cell_id"], float(row["rxpower_dbm"])))
            out = []
            for (lx, ly), entries in by_loc.items():
                best_cid, best_rsrp = max(entries, key=lambda item: item[1])
                sinr = 15.0 if best_rsrp > -100.0 else -5.0
                out.append(
                    {
                        "loc_x": lx,
                        "loc_y": ly,
                        "cell_id": best_cid,
                        "rsrp_dbm": best_rsrp,
                        "sinr_db": sinr,
                    }
                )
            return _FakeDf(out)

        fake_deps = {
            "pandas": _FakePd,
            "numpy": _FakeNp,
            "torch": _FakeTorch,
            "gpytorch": object(),
            "BayesianDigitalTwin": _FakeBdt,
            "perform_attachment": _fake_perform_attachment,
        }

        with (
            mock.patch.dict(sys.modules, {"pandas": _FakePd}),
            mock.patch("maveric_bdt_adapter._try_load_maveric_bdt", return_value=fake_deps),
        ):
            twin = MavericBayesianRfTwin()
            self.assertEqual(twin.backend, "maveric-bdt")
            self.assertEqual(set(train_calls), {"cell-1", "cell-2", "cell-3"})

            ev1 = twin.evaluate()
            ev2 = twin.evaluate()
            self.assertEqual(len(train_calls), 3)
            self.assertEqual(len(predict_calls), 6)
            self.assertEqual(ev1.backend, "maveric-bdt")
            self.assertEqual(ev2.backend, "maveric-bdt")
            self.assertTrue(ev1.coverage_sla_ok)
            self.assertEqual(len(ev1.ue_attachments), 30)
            self.assertTrue(
                all(att["rxpower_stddev_dbm"] == 1.25 for att in ev1.ue_attachments)
            )

            all_locked = {
                cid: c.with_update(admin_state="LOCKED")
                for cid, c in default_cells().items()
            }
            ev_locked = twin.evaluate(all_locked)
            self.assertEqual(ev_locked.backend, "maveric-bdt")
            self.assertFalse(ev_locked.coverage_sla_ok)
            self.assertEqual(ev_locked.weak_coverage_pct, 100.0)
            self.assertEqual(len(ev_locked.ue_attachments), 30)


@unittest.skipUnless(
    MAVERIC_BDT_AVAILABLE,
    "Requires LF Connectivity MAVERIC radp, torch, gpytorch, and pandas",
)
class TestMavericBayesianRfTwinIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.twin = MavericBayesianRfTwin(maxiter=45, lr=0.08)

    def test_gp_twin_baseline_vs_cell_lock_and_downtilt(self) -> None:
        self.assertEqual(self.twin.backend, "maveric-bdt")
        self.assertEqual(set(self.twin._models), {"cell-1", "cell-2", "cell-3"})

        base = self.twin.evaluate()
        self.assertEqual(base.backend, "maveric-bdt")
        self.assertTrue(base.coverage_sla_ok)
        self.assertLessEqual(base.weak_coverage_pct, 15.0)
        self.assertEqual(base.cells["cell-1"].availability_status, "IN_SERVICE")
        self.assertEqual(len(base.ue_attachments), 30)
        self.assertTrue(
            all("rxpower_stddev_dbm" in att for att in base.ue_attachments)
        )

        # Locking capacity cell-2 leaves coverage SLA intact
        cells_c2 = default_cells()
        cells_c2["cell-2"] = cells_c2["cell-2"].with_update(
            admin_state="LOCKED", rrm_policy_id="es-sleep-tilt=10"
        )
        ev_c2 = self.twin.evaluate(cells_c2)
        self.assertEqual(ev_c2.backend, "maveric-bdt")
        self.assertTrue(ev_c2.coverage_sla_ok)
        self.assertEqual(ev_c2.cells["cell-2"].availability_status, "OFF_LINE")

        # Locking high-load macro cell-1 triggers coverage SLA breach
        cells_c1 = default_cells()
        cells_c1["cell-1"] = cells_c1["cell-1"].with_update(
            admin_state="LOCKED", rrm_policy_id="es-aggressive-sleep"
        )
        ev_c1 = self.twin.evaluate(cells_c1)
        self.assertEqual(ev_c1.backend, "maveric-bdt")
        self.assertFalse(ev_c1.coverage_sla_ok)
        self.assertGreater(ev_c1.weak_coverage_pct, 15.0)
        self.assertEqual(ev_c1.cells["cell-1"].availability_status, "FAILED")

        # Severe downtilt on cell-1 degrades mean RSRP / coverage compared to baseline
        cells_dt = default_cells()
        cells_dt["cell-1"] = cells_dt["cell-1"].with_update(
            admin_state="UNLOCKED", rrm_policy_id="bad-tilt=22"
        )
        ev_dt = self.twin.evaluate(cells_dt)
        self.assertEqual(ev_dt.backend, "maveric-bdt")
        self.assertGreater(ev_dt.weak_coverage_pct, base.weak_coverage_pct)
        self.assertLess(
            ev_dt.cells["cell-1"].mean_rsrp_dbm,
            base.cells["cell-1"].mean_rsrp_dbm,
        )

    def test_all_cells_locked_handled_cleanly(self) -> None:
        all_locked = {
            cid: c.with_update(admin_state="LOCKED")
            for cid, c in default_cells().items()
        }
        ev = self.twin.evaluate(all_locked)
        self.assertEqual(ev.backend, "maveric-bdt")
        self.assertFalse(ev.coverage_sla_ok)
        self.assertEqual(ev.weak_coverage_pct, 100.0)
        self.assertEqual(len(ev.ue_attachments), 30)
        for kpi in ev.cells.values():
            self.assertEqual(kpi.operational_state, "DISABLED")
            self.assertEqual(kpi.availability_status, "FAILED")

    def test_wiring_into_maveric_southbound_server(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maveric_bdt_sb_") as tmp:
            sock_path = Path(tmp) / "sb.sock"
            with MavericSouthboundServer(sock_path, twin=self.twin) as srv:  # type: ignore[arg-type]
                self.assertEqual(srv.last_evaluation.backend, "maveric-bdt")
                req = {
                    "tx_id": "tx-bdt-c2-lock",
                    "commit_seq": 1,
                    "writer_principal": "rapp_es",
                    "session_id": 11,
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
                v_reply = _unix_ndjson_rpc(sock_path, {"phase": "validate", "request": req})
                self.assertTrue(v_reply["ok"])
                a_reply = _unix_ndjson_rpc(sock_path, {"phase": "apply", "request": req})
                self.assertTrue(a_reply["ok"])
                self.assertEqual(srv.last_evaluation.backend, "maveric-bdt")
                by_id = {entry["id"]: entry for entry in a_reply["operational"]}
                self.assertEqual(by_id["cell-2"]["operational_state"], "DISABLED")
                self.assertEqual(by_id["cell-2"]["availability_status"], "OFF_LINE")


if __name__ == "__main__":
    unittest.main()
