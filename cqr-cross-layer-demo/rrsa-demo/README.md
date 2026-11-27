# Proof Before Spec
## Executable evidence for 6G standardization

This IEEE RRSA demonstrator uses one narrow question to illustrate a proposed way to develop requirements. Can an SMO determine whether its original O1 change took effect after a timeout? Open the viewer to compare two runs with identical configuration read-back and different write histories.

1. Agree on an observable failure case and write the expected outcome before testing.
2. Run the same checks with distinct implementations and retain both successes and failures.
3. Map the behavior to existing management interfaces. Propose normative text for a demonstrated gap, and retain the case as a candidate conformance test.

The candidate records link evidence, a scoped permit, an operation identity, a controller receipt and service verification. Their Python serialization, signing choices and field names are reference choices for discussion.

## Run it

Use Python 3.10 or newer. From the extracted folder:

```sh
python3 rrsa_demo.py --output demo-output
```

Open `demo-output/RRSA-Demo.html` in a browser. Use the adapter and scenario selectors to compare results and expand the exported trace. The runner exits with an error if an observed outcome differs from the case expectations. The viewer is a self-contained offline replay. Re-run Python to generate fresh results and timestamps.

| Case | Observable criterion |
|---|---|
| Verified recovery | One effect and a bound receipt. The affected and protected service windows both pass. |
| Target replaced | Owner refuses and zero effects occur. Requester stays uncertain without a structured refusal receipt. |
| Reply lost, receipt found | A reopened requester journal reconciles the original operation and the effect count stays at one. |
| Reply lost, no receipt | Requester stays uncertain after reconciliation and the incident remains unresolved. |
| Same state, different writer (O1 only) | The first request never reaches the node. Another writer unlocks the same cell. The read-back and synthetic service results match the receipt-loss case, and the original operation remains unknown. |
| Protected service harmed | The owner applies one effect. The verifier keeps the incident unresolved. |

The demo uses the CQR lifecycle, permit, journal, owner and service-verification modules from the local working tree based on commit `35805b5`. The core leg uses the original forwarding adapter with a simulated backend. The RAN leg models an SMO requesting that an O-DU change `NRCellDU.administrativeState` from `LOCKED` to `UNLOCKED`. The trace labels the simulated configuration request and read-back as NETCONF `edit-config` and `get-config` on the running datastore. Both operations use an in-process fixture with no wire transport or YANG validation. The operation-specific receipt, revision tokens, and fault modes are local research mechanisms. Both share the original owner logic. The two fixtures support a comparison of adapter behavior within one reference stack. Independent interoperability, live RAN operation, source authentication, and real service KPI validation remain open. Keys and samples are local synthetic fixtures.

## Workshop discussion

Offer the cases as a shared test pack. Ask an operator to review the expected outcomes and an independent implementer to run equivalent cases through an existing management interface. Record which semantics that interface already carries, which require a mapping, and which remain ambiguous. A candidate specification requirement should cite the result and its test.

[IEEE RRSA programme](https://engagestandards.ieee.org/ORAN-Summit-2026.html) · [Autonomous RAN Assurance program](https://github.com/mgunjan/autonomous-ran-assurance)

Grounding for the case: [3GPP TS 28.541 v18.11.0, NRCellDU attribute properties](https://www.etsi.org/deliver/etsi_ts/128500_128599/128541/18.11.00_60/ts_128541v181100p.pdf), [RFC 6241 §§7.1–7.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-7), and the [O-RAN Alliance OAM interface overview](https://www.o-ran.org/blog/59-new-or-updated-o-ran-technical-documents-released-since-march-2026).
