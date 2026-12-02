# Autonomous RAN Assurance: Scoped Authority, Change Provenance, and Cross-Layer Service Verification

**Independent Research Program · Milind Gunjan (Member, IEEE)**

As mobile networks evolve from **O-RAN** toward **AI-RAN** and **6G**, SMO rApps, Near-RT RIC xApps, SON functions, and platform controllers act concurrently on shared managed objects. Safe autonomous management requires separating **pre-action authorization** from **three distinct post-action verification questions**:

- **Pre-Action Authorization (`AuthZ`):** *Which autonomous agent or principal is permitted to act, on which exact target version and service epoch, and are confirmation tokens scoped to that principal?*
- **`Q1` — Observed Configuration State:** *What configuration value does the managed node currently report (`get-config`)?*
- **`Q2` — Operation / Change Provenance:** *After a lost or asynchronous reply or server-process restart, did **my** operation cause the observed state transition—or did another authorized writer?*
- **`Q3` — Cross-Layer Service Verification:** *Even when configuration state (`Q1`) and operation provenance (`Q2`) are confirmed, did the intended service recover without degrading protected slices under the exact bound verification policy?*

---

## Architecture: Closing the O2-to-O1 Provenance Chasm

```text
  Cloud-Native O2 Layer (Kubernetes / Nephio)
  └── Server-Side Apply tracks per-field controller ownership (`managedFields`)
  ─────────────────────────────── O1 Boundary ───────────────────────────────
  RAN Management Layer (O-RAN O1 / NETCONF / 3GPP MnS)
  └── State-centric YANG datastores (`running`/`candidate`) report Q1 state without writer identity
        │
        ├──▶ [1] o1-evidence-demo     Observational-equivalence fault test pack (`T0–T6` + `T7`)
        │                             (`netopeer2` + `Clixon` + version-pinned `DECISION_RULE.md`)
        ├──▶ [2] o1-netconfd-rs       Author-built Rust O1/NETCONF reference server
        │                             (7/7 lost-reply attribution on `M4b`/`M5b`, `redb` ACID WAL)
        └──▶ [3] cqr-cross-layer-demo Cross-layer 5G Core + O1 assurance contract
                                      (15 scenarios separating AuthZ, Q1, Q2, and Q3)
```

---

## Open-Source Repositories in This Program

| Pillar | Repository / Folder | Scope & Evidence Boundary |
| :--- | :--- | :--- |
| **O1 Multi-Server Fault Test Pack, Paper & Slides** | **[`mgunjan/o1-evidence-demo`](https://github.com/mgunjan/o1-evidence-demo)** | 7 lost-reply/restart fault cases (`T1–T6`, plus `T0` control and `T7` multi-cell noise) and version-pinned [`DECISION_RULE.md`](https://github.com/mgunjan/o1-evidence-demo/blob/main/DECISION_RULE.md) (`v2.0` / `v1.0`). Evaluates two independent C NETCONF servers (`netopeer2 f196f34`, `Clixon 3dba587`), a rule-based agent policy (`4/7` wrong credits under `S1`), and a synthetic closed-loop bandit sensitivity simulation (`ml_impact.py`). |
| **Rust O1 / NETCONF Reference Server** | **[`mgunjan/o1-netconfd-rs`](https://github.com/mgunjan/o1-netconfd-rs)** | Author-built, zero-C-dependency Rust NETCONF-over-SSH server (`14686f9`, `tokio` + `russh` + `redb` ACID WAL, `35/35` locked CI tests passing, custom extensions isolated in `urn:mgunjan:o1-netconfd-rs:*`) demonstrating that a session-bound provenance profile achieves `7/7` exact attribution (`0` misattributions) across server-process restarts. Excluded from independent-implementation claims under Rule 4. |
| **Cross-Layer Service Assurance (`AuthZ` + `Q1 / Q2 / Q3`)** | **[`./cqr-cross-layer-demo`](./cqr-cross-layer-demo)** | Runnable 15-scenario CQR-derived fixture suite across **5G Core** and **O-RAN O1** (`rrsa_demo.py`), interactive trace viewer (`RRSA-Demo.html`), and local `RFC 6242` framing probe (`netconf_probe.py`), verifying independent target-version replacement, epoch pinning, and cryptographic verification-policy binding. |
| **Track 2: MAVERIC RF Digital Twin + O1 Closed-Loop Bridge** | **[`maveric_rf_twin.py`](./maveric_rf_twin.py)** · **[`maveric_o1_bridge.py`](./maveric_o1_bridge.py)** | Connects `o1-netconfd-rs --southbound-sock` (`AF_UNIX` NDJSON `validate -> apply -> abort`) to a 3-cell / 30-UE RF Digital Twin (`MavericRfTwin`, supporting LF Connectivity MAVERIC `radp` when installed or zero-dependency `builtin-3gpp-rf` fallback) and verifies 4 multi-rApp (`rapp_es` vs `rapp_lb`) closed-loop scenarios (`H1`, `H2`, `#27 If-Match`, and `T4 / Q3` RF coverage collapse + rollback) over `Q1 + Q2 + Q3`. |
| **Cross-Interface E3 (dApp) + O1 (rApp) Bridge** | **[`e3_o1_bridge.py`](./e3_o1_bridge.py)** | Implements an E3AP JSON-over-POSIX (`AF_UNIX`) bridge modeled on `wineslab/libe3` (`PosixConnector` + `JsonEncoder`, `E3Agent` roles `RAN` and `DAPP`, using `libe3` Python SWIG bindings when installed or zero-dependency `builtin-e3ap-posix-json` fallback) wired to `o1-netconfd-rs` and `MavericRfTwin` across 3 scenarios (`E3-H2` backhaul stall, `E3-LEASE` priority protection, and `E3-PRB-UNION` widening-only blanking + `Q3`). |

---

## Alignment with Active 6G & Open RAN Pre-Standards Work (3GPP Rel-20 → Rel-21 Window)

| Standardization Body & Active Work Item | Relationship to the Experiments |
| :--- | :--- |
| **O-RAN WG10 (`ETSI TS 104 043 V11.0.0` §6.1.1)** | O1 V11 already requires persistence of provisioning results across reset (`REQ-GNC-FUN-8`), while leaving NETCONF notifications and confirmed commit optional (`REQ-GNC-FUN-1/2`). Commercial O1 product testing of post-reconnect retrieval and operation correlation is the proposed **IEEE RRSA multi-vendor interoperability experiment**. |
| **IETF NETCONF / NMOP (`RFC 6241` §8.4.1, §8.4.4.1, §8.4.5.1, Appendix C; `RFC 6470`; `txid`)** | `RFC 6241` §8.4.1 and Appendix C specify `invalid-value` when `persist-id` mismatches an active confirmed commit, whereas `netopeer2` and `Clixon` diverge when **no** confirmed commit is pending (`T2`, `T3b`, `T5`) and `netopeer2` accepts a stale rolled-back token after process restart (`T3a`, `T3c`). |
| **3GPP SA5 Rel-20 `TR 32.801-01` (`FS_6G_OAM`)** & **`TS 28.532 / 28.104 / 28.105`** | `notifyMOIChanges` (`TS 28.532`) provides an optional coarse `sourceIndicator`, and `TS 28.104` / `TS 28.105` consume CM updates without writer identity. Synthetic simulation (`ml_impact.py`) bounds sensitivity to false-credit label noise; live AI-RAN RF validation is proposed future work. |
| **3GPP SA3 Rel-20 `TR 33.801-01`**, **O-RAN WG11 (`TS 104 104`)**, **ETSI `GR ZSM 020`** | `T5` (shared account) and `T6` (cross-principal `cancel-commit`) motivate per-agent NACM identities and principal-scoped confirmation tokens (`--strict-persist-owner`). |

---

## 30-Second Quickstart

**Host (Python 3.10+ stdlib only — zero external dependencies):**

```bash
python3 -m unittest discover -s tests -v
python3 maveric_o1_bridge.py --json
python3 e3_o1_bridge.py --json
python3 cqr-cross-layer-demo/rrsa-demo/rrsa_demo.py --output /tmp/cqr-showcase
python3 cqr-cross-layer-demo/netconf_probe.py --output /tmp/cqr-showcase/NETCONF-Transcripts.json
```

**Real LF Connectivity MAVERIC in Docker (CPU-only PyTorch + GPyTorch + `lf-connectivity/maveric`):**

```bash
./docker/run_maveric_tests.sh
```

To run Track 2 or the E3+O1 bridge live over SSH2 against a local `o1-netconfd-rs` build (with `paramiko` installed):

```bash
O1_NETCONFD_BIN=../o1-netconfd-rs/target/debug/o1-netconfd-rs \
  python3 maveric_o1_bridge.py --mode live-ssh --json
O1_NETCONFD_BIN=../o1-netconfd-rs/target/debug/o1-netconfd-rs \
  python3 e3_o1_bridge.py --mode live-ssh --json
```

---

## Honesty Matrix: Implemented vs. Built-in RF Model vs. Real MAVERIC Docker

| Layer / Capability | Implemented | Built-in RF Model (Default Host Run) | Real MAVERIC Docker (`./docker/run_maveric_tests.sh`) |
| :--- | :--- | :--- | :--- |
| **O1 / NETCONF Provenance & `If-Match` / `Q1 + Q2`** | Real `AF_UNIX` two-phase southbound protocol (`validate -> apply -> abort`), `tx_id` / `writer_principal` provenance, and CQR `Q3` contract verification in `maveric_o1_bridge.py` & `e3_o1_bridge.py`. | Uses the in-process NETCONF server unless `O1_NETCONFD_BIN` and `paramiko` are present for live SSH2 against `o1-netconfd-rs`. | Runs with `paramiko` + `ncclient` installed in `python:3.10-slim` (unit tests exercise in-process mode unless `O1_NETCONFD_BIN` is mounted). |
| **RF Digital Twin (`MavericRfTwin`)** | Dynamic backend loader in `maveric_rf_twin.py` with `backend="maveric-radp"` or `backend="builtin-3gpp-rf"`. | Default host runs (without `radp` installed) use the deterministic 3-cell / 30-UE `builtin-3gpp-rf` 3GPP-style propagation & attachment model. | Clones `https://github.com/lf-connectivity/maveric.git` into `/opt/maveric` (`PYTHONPATH=/opt/maveric:/workspace`) with CPU-only `torch`, `gpytorch`, `numpy`, `pandas`, `scipy`, `scikit-learn`, enabling real MAVERIC imports (`BayesianDigitalTwin` + `perform_attachment` + `CcoEngine`) and `backend="maveric-radp"` cell attachment. |
| **E3 (dApp) + PRB Blanking Union** | Real `AF_UNIX` JSON-over-POSIX E3AP transport (`E3Agent`), lease priority protection, and widening-only PRB mask union in `e3_o1_bridge.py`. | Uses `builtin-e3ap-posix-json` when `wineslab/libe3` SWIG bindings (`libe3py`) are not installed. | Runs the full `tests/` suite inside the MAVERIC container alongside `test_e3_o1_bridge.py` and `test_quickstart_ci.py`. |

---

## Publications & Talks

- **IEEE RRSA Summit (Dec 2026):** *From State Management to Causal Provenance: Verifying AI Agent Actions over O1, from O-RAN to AI-RAN* — [Test Pack, Paper & Slides](https://github.com/mgunjan/o1-evidence-demo)
- **IEEE CQR Track, RTC Conference (Chicago, Sep 2026):** *Cross-Layer Assurance for Agentic 5G/6G Networks: From Fault Injection to Safe Closed-Loop Action*

## Disclosure & License

Independent research. All views, designs, and conclusions are the author's own and do not represent any employer. Source code in `cqr-cross-layer-demo/` and `tests/` is licensed under **Apache-2.0** (see `cqr-cross-layer-demo/rrsa-demo/LICENSE` and `NOTICE`).
