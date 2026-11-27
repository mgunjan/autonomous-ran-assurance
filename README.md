# Autonomous RAN Assurance: From State Management to Causal Provenance & Cross-Layer Service Verification

**Independent Research Program · Milind Gunjan (Member, IEEE)**

As mobile networks evolve from **O-RAN** toward **AI-RAN** and **6G**, autonomous agents, SMO applications, rApps/xApps, and SON loops act concurrently on live network functions. Traditional telecom management interfaces (`O1 / NETCONF`, `3GPP MnS`) are **state-centric** (*what is the configuration now?*), leaving an accountability and safety gap across three distinct operational questions:

1. **Identity & Scoped Authority:** *Which autonomous agent or principal is permitted to act, and are confirmation tokens bound to that principal?*
2. **Causal Write Provenance (`Q2`):** *After an asynchronous write, timeout, or restart, did **my** operation cause the observed configuration transition—or did another authorized writer?*
3. **Cross-Layer Service Assurance (`Q3`):** *Even when configuration (`Q1`) and operation provenance (`Q2`) are confirmed, did the intended service recover without degrading protected slices across the RAN and 5G Core?*

---

## Architecture: Closing the O2-to-O1 Provenance Gap

```text
  Cloud-Native O2 Layer (Kubernetes / Nephio)
  └── Server-Side Apply tracks per-field controller ownership (`managedFields`)
  ─────────────────────────────── O1 Boundary ───────────────────────────────
  RAN Management Layer (O-RAN O1 / NETCONF / 3GPP MnS)
  └── State-centric YANG datastores (`running`/`candidate`) lose writer identity
        │
        ├──▶ [1] o1-evidence-demo     Observational-equivalence fault benchmark
        │                             (netopeer2 + Clixon + pre-registered rule)
        ├──▶ [2] o1-netconfd-rs       Zero-/dev/shm Rust O1 sidecar for GPU O-CU/O-DU
        │                             (7/7 lost-reply attribution, hash-chained WAL)
        └──▶ [3] cqr-cross-layer-demo Cross-layer 5G Core + O1 service gate
                                      (11 scenarios separating Q1, Q2, and Q3)
```

---

## Open-Source Repositories in This Program

| Pillar | Repository / Folder | What It Provides |
| :--- | :--- | :--- |
| **O1 Multi-Server Provenance Benchmark & IEEE Paper** | **[`mgunjan/o1-evidence-demo`](https://github.com/mgunjan/o1-evidence-demo)** | 8-case observational-equivalence NETCONF fault harness (`T0–T6`), SHA-256 pre-registered standards decision rule, 10-run latency data, `netopeer2/sysrepo` + `Clixon` baselines, rule-based agent ledger (`S1–S4`), and IEEE RRSA 2026 paper & slides. |
| **Crash-Safe Rust O1 Sidecar for GPU `O-CU` / `O-DU`** | **[`mgunjan/o1-netconfd-rs`](https://github.com/mgunjan/o1-netconfd-rs)** | Zero-C-dependency, zero-`/dev/shm` Rust NETCONF-over-SSH sidecar (`tokio` + `russh` + `quick-xml`, native `aarch64` Grace/BlueField-3 DPU and `x86_64`) with atomic `PendingCommitState` WAL persistence and durable `RFC 6470` / `RFC 5277` replay—achieving **7/7 lost-reply `D` (`0` misattributions)** across crash restarts without CUDA/DPDK shared-memory contention. |
| **Cross-Layer Service Assurance (`Q1 ≠ Q2 ≠ Q3`)** | **[`./cqr-cross-layer-demo`](./cqr-cross-layer-demo)** | Runnable 11-scenario CQR-derived simulation across **5G Core** and **O-RAN O1** plus an offline interactive trace viewer (`RRSA-Demo.html`) and standalone `RFC 6242` XML pipe probe (`netconf_probe.py`), demonstrating why configuration state, operation receipts, and protected-service SLAs must be verified independently. |

---

## Alignment with Active 6G & Open RAN Standardization (3GPP Rel-20 → Rel-21 Window)

3GPP **Release 20** is currently in its **6G Study Phase** ahead of normative **Release 21** work in 2027, giving pre-standards bodies such as the **IEEE SA Rapid Reaction Standardization Activity (RRSA)** a concrete window to contribute multi-implementation evidence:

| Standardization Body & Active Work Item | Gap Addressed by This Program |
| :--- | :--- |
| **3GPP SA5 Rel-20 `TR 32.801-01` (`FS_6G_OAM`)** & **`TS 28.532 / 28.104 / 28.105`** | `TS 28.104` (MDA) and `TS 28.105` (AI/ML management) ingest CM history without writer identity, and `notifyMOIChanges` carries only an optional coarse `sourceIndicator`. Provides testable writer-provenance cases for 6G OAM. |
| **3GPP SA2 Rel-20 `TR 23.801-01` (KI#18 AI Agents, KI#21 Data Framework)** & **`TS 23.288` (NWDAF)** | Connects device-side write provenance to 6G data lineage and prevents unattributed writes from entering analytics, federated learning, and world-model pipelines as label noise. |
| **3GPP SA3 Rel-20 `TR 33.801-01` (`FS_6G_SEC`)**, **O-RAN WG11 (`TS 104 104`)**, **ETSI `GR ZSM 020`** | Demonstrates shared-credential collapse (`T5`) and `persist-id` bearer-token hijacking (`T6`), motivating per-agent NACM identity and principal-scoped confirmation tokens (`--strict-persist-owner`). |
| **O-RAN WG10 (`ETSI TS 104 043`)** & **IETF NETCONF / NMOP (`RFC 6241 §8.4.5.1`, `txid`, `draft-mw-nmop-yang-ai-challenges`)** | Identifies normative asymmetry between `RFC 6241` §8.4.4.1 (`cancel-commit`) and §8.4.5.1 (`commit`) across independent servers and demonstrates a crash-consistent reference state machine. |

---

## Quick Start: Run the Cross-Layer `Q1 / Q2 / Q3` Showcase Locally

Requires only Python 3.10+ (standard library only):

```bash
python3 cqr-cross-layer-demo/rrsa-demo/rrsa_demo.py --output /tmp/cqr-showcase
python3 cqr-cross-layer-demo/netconf_probe.py --output /tmp/cqr-showcase/NETCONF-Transcripts.json
open /tmp/cqr-showcase/RRSA-Demo.html
```

For the live wire-level multi-server NETCONF benchmark (`netopeer2`, `Clixon`, and `o1-netconfd-rs`), clone [`mgunjan/o1-evidence-demo`](https://github.com/mgunjan/o1-evidence-demo) and [`mgunjan/o1-netconfd-rs`](https://github.com/mgunjan/o1-netconfd-rs).

---

## Publications & Talks

- **IEEE RRSA Summit (Dec 2026):** *From State Management to Causal Provenance: Open Benchmarks and a Crash-Safe Rust Architecture for Autonomous O-RAN and AI-RAN* — [Paper & Slides](https://github.com/mgunjan/o1-evidence-demo)
- **IEEE CQR Track, RTC Conference (Chicago, Sep 2026):** *Cross-Layer Assurance for Agentic 5G/6G Networks: From Fault Injection to Safe Closed-Loop Action*

## Disclosure & License

Independent research. All views, designs, and conclusions are the author's own and do not represent any employer. Source code in `cqr-cross-layer-demo/` is licensed under **Apache-2.0** (see `cqr-cross-layer-demo/rrsa-demo/LICENSE` and `NOTICE`).
