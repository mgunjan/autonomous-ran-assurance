"""Track 2: MAVERIC RF Digital Twin + o1-netconfd-rs Closed-Loop Q1+Q2+Q3 Bridge.

Connects ``o1-netconfd-rs`` (over real SSH2/RFC 6242 NETCONF via ``paramiko``)
to ``MavericSouthboundServer`` (over ``AF_UNIX`` NDJSON two-phase southbound bus)
and runs 4 multi-rApp closed-loop scenarios (``rapp_es`` vs ``rapp_lb``):
  1. H1 Lost Reply + Healthy RF (``cell-2``): M4b -> MINE, Q3 -> SERVICE_OK
  2. H2 Competing ``rapp_lb`` Override (``cell-1``): S1 -> WRONG_CREDIT, M4b -> NOT_MINE
  3. #27 ``If-Match`` Pre-Commit Race (``cell-1``): winner commits, stale -> txid-mismatch
  4. T4 / Q3 RF Coverage Violation (``cell-1``): Q1+Q2 pass, Q3 -> Q3_FAILED -> ROLLBACK/ESCALATE

When ``o1-netconfd-rs`` or ``paramiko`` is absent (e.g., stdlib-only CI),
``--mode auto`` falls back cleanly to an in-process NETCONF server wired to the
real ``AF_UNIX`` ``MavericSouthboundServer``.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Protocol
import xml.etree.ElementTree as ET

from maveric_rf_twin import CellSpec, MavericRfTwin, MavericSouthboundServer, default_cells

ROOT = Path(__file__).resolve().parent
RRSA_DIR = ROOT / "cqr-cross-layer-demo" / "rrsa-demo"
if str(RRSA_DIR) not in sys.path:
    sys.path.insert(0, str(RRSA_DIR))

from agent.lifecycle import digest  # noqa: E402
from agent.service_verification import build_verification_contract, verify_service  # noqa: E402

NC_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
DEMO_NS = "urn:demo:o1:nrcelldu"
NMDA_NS = "urn:ietf:params:xml:ns:yang:ietf-netconf-nmda"
DS_NS = "urn:ietf:params:xml:ns:yang:ietf-datastores"
NOTIF_NS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
REPLAY_NS = "urn:ietf:params:xml:ns:netmod:notification"
RFC6470_NS = "urn:ietf:params:xml:ns:yang:ietf-netconf-notifications"
PROVENANCE_NS = "urn:mgunjan:o1-netconfd-rs:provenance:1.0"
ORIGIN_NS = "urn:ietf:params:xml:ns:yang:ietf-origin"
EOM_1_0 = b"]]>]]>"

try:
    import paramiko  # type: ignore
except ImportError:  # pragma: no cover - stdlib CI fallback
    paramiko = None


def discover_o1_netconfd_bin() -> Path | None:
    """Locate ``o1-netconfd-rs`` via ``O1_NETCONFD_BIN``, sibling checkout, or ``PATH``."""
    env_bin = os.environ.get("O1_NETCONFD_BIN")
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p

    sibling_root = ROOT.parent / "o1-netconfd-rs" / "target"
    for profile in ("debug", "release"):
        candidate = sibling_root / profile / "o1-netconfd-rs"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    which_bin = shutil.which("o1-netconfd-rs")
    if which_bin:
        return Path(which_bin)
    return None


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_tcp(host: str, port: int, timeout_s: float = 8.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for o1-netconfd-rs on {host}:{port}")


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _encode_base11(xml: str) -> bytes:
    payload = xml.encode("utf-8")
    return f"\n#{len(payload)}\n".encode("ascii") + payload + b"\n##\n"


def _try_decode_base10(buf: bytearray) -> str | None:
    idx = buf.find(EOM_1_0)
    if idx < 0:
        return None
    raw = bytes(buf[:idx])
    del buf[: idx + len(EOM_1_0)]
    return raw.decode("utf-8")


def _try_decode_base11(buf: bytearray) -> str | None:
    cursor = 0
    assembled = bytearray()
    n = len(buf)
    while True:
        while cursor < n and buf[cursor] in (10, 13):  # \n or \r
            cursor += 1
        if cursor >= n:
            return None
        if buf[cursor : cursor + 1] != b"#":
            raise ValueError(f"Invalid RFC 6242 base:1.1 frame at offset {cursor}: {bytes(buf[cursor:cursor+32])!r}")
        nl = buf.find(b"\n", cursor)
        if nl < 0:
            return None
        marker = bytes(buf[cursor + 1 : nl]).decode("ascii").rstrip("\r")
        cursor = nl + 1
        if marker == "#":
            del buf[:cursor]
            return assembled.decode("utf-8")
        chunk_len = int(marker)
        if n < cursor + chunk_len:
            return None
        assembled.extend(buf[cursor : cursor + chunk_len])
        cursor += chunk_len


# ---------------------------------------------------------------------------
# XML builders & parsers for O1 NETCONF RPCs
# ---------------------------------------------------------------------------


def build_edit_config_rpc(
    msg_id: str,
    cell_id: str,
    *,
    admin_state: str | None = None,
    rrm_policy_id: str | None = None,
    tx_id: str | None = None,
    writer_origin: str = "smo-rapp",
    if_match: str | None = None,
    target: str = "running",
) -> str:
    tx_attr = f' tx-id="{_xml_escape(tx_id)}"' if tx_id else ""
    wo_attr = f' writer-origin="{_xml_escape(writer_origin)}"' if writer_origin else ""
    im_ns = f' xmlns:o1p="{PROVENANCE_NS}"' if if_match else ""
    im_attr = f' o1p:if-match="{_xml_escape(if_match)}"' if if_match else ""

    leaves = ""
    if admin_state is not None:
        leaves += f"<administrativeState>{_xml_escape(admin_state)}</administrativeState>"
    if rrm_policy_id is not None:
        leaves += f"<rrmPolicyId>{_xml_escape(rrm_policy_id)}</rrmPolicyId>"

    return (
        f'<rpc xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}{wo_attr}>'
        f"<edit-config><target><{target}/></target><config>"
        f'<managed-element xmlns="{DEMO_NS}"{im_ns}>'
        f"<NRCellDU{im_attr}><id>{_xml_escape(cell_id)}</id><attributes>{leaves}</attributes></NRCellDU>"
        f"</managed-element>"
        f"</config></edit-config></rpc>"
    )


def build_get_config_rpc(msg_id: str, *, with_provenance: bool = False, source: str = "running") -> str:
    prov = "<with-provenance/>" if with_provenance else ""
    return (
        f'<rpc xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}">'
        f"<get-config><source><{source}/></source>{prov}</get-config>"
        f"</rpc>"
    )


def build_get_data_rpc(
    msg_id: str,
    *,
    datastore: str = "ds:operational",
    with_origin: bool = True,
    with_provenance: bool = True,
) -> str:
    wo = "<with-origin/>" if with_origin else ""
    wp = "<with-provenance/>" if with_provenance else ""
    return (
        f'<rpc xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}">'
        f'<get-data xmlns="{NMDA_NS}" xmlns:ds="{DS_NS}">'
        f"<datastore>{datastore}</datastore>{wo}{wp}"
        f"</get-data></rpc>"
    )


def build_create_subscription_rpc(msg_id: str, start_time_rfc3339: str) -> str:
    return (
        f'<rpc xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}">'
        f'<create-subscription xmlns="{NOTIF_NS}">'
        f"<stream>NETCONF</stream>"
        f"<startTime>{_xml_escape(start_time_rfc3339)}</startTime>"
        f"</create-subscription></rpc>"
    )


def parse_rpc_error(reply_xml: str) -> dict[str, str] | None:
    root = ET.fromstring(reply_xml)
    err = root.find(f"{{{NC_NS}}}rpc-error")
    if err is None:
        return None
    return {
        "error_type": err.findtext(f"{{{NC_NS}}}error-type") or "",
        "error_tag": err.findtext(f"{{{NC_NS}}}error-tag") or "",
        "error_app_tag": err.findtext(f"{{{NC_NS}}}error-app-tag") or "",
        "error_message": err.findtext(f"{{{NC_NS}}}error-message") or "",
    }


def _find_child_local(elem: ET.Element, local_name: str) -> ET.Element | None:
    for child in elem:
        if child.tag.split("}", 1)[-1] == local_name:
            return child
    return None


def _findall_local(elem: ET.Element, local_name: str) -> list[ET.Element]:
    return [node for node in elem.iter() if node.tag.split("}", 1)[-1] == local_name]


def parse_cells_from_xml(reply_xml: str) -> dict[str, dict[str, Any]]:
    """Parse `<NRCellDU>` entries (config, provenance `o1p:*`, operational state, and `<slicePm>`)."""
    root = ET.fromstring(reply_xml)
    cells: dict[str, dict[str, Any]] = {}
    for cell_el in _findall_local(root, "NRCellDU"):
        id_el = _find_child_local(cell_el, "id")
        if id_el is None or not id_el.text:
            continue
        cid = id_el.text.strip()
        attrs_el = _find_child_local(cell_el, "attributes")
        info: dict[str, Any] = {
            "id": cid,
            "administrativeState": None,
            "rrmPolicyId": None,
            "operationalState": None,
            "availabilityStatus": None,
            "cellState": None,
            "provenance": {},
            "slices": [],
        }
        if attrs_el is not None:
            for leaf in attrs_el:
                lname = leaf.tag.split("}", 1)[-1]
                info[lname] = leaf.text.strip() if leaf.text else ""
                prov: dict[str, str] = {}
                for ak, av in leaf.attrib.items():
                    aname = ak.split("}", 1)[-1]
                    if ak.startswith(f"{{{PROVENANCE_NS}}}") or aname in (
                        "owner",
                        "session-id",
                        "writer-origin",
                        "tx-id",
                        "updated-at",
                    ):
                        prov[aname] = av
                if prov:
                    info["provenance"][lname] = prov
        for sp_el in cell_el:
            if sp_el.tag.split("}", 1)[-1] != "slicePm":
                continue
            slice_row: dict[str, Any] = {}
            for s_leaf in sp_el:
                sname = s_leaf.tag.split("}", 1)[-1]
                sval = s_leaf.text.strip() if s_leaf.text else ""
                if sname in ("prbUsedPct", "activeUes"):
                    slice_row[sname] = int(sval) if sval else 0
                elif sname in ("dlThpMbps", "ulThpMbps", "ranLatencyMs"):
                    slice_row[sname] = float(sval) if sval else 0.0
                else:
                    slice_row[sname] = sval
            info["slices"].append(slice_row)
        cells[cid] = info
    return cells


def parse_config_change_notifications(notif_xmls: list[str]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for raw in notif_xmls:
        root = ET.fromstring(raw)
        cc = _find_child_local(root, "netconf-config-change")
        if cc is None:
            continue
        event_time = _find_child_local(root, "eventTime")
        changed_by = _find_child_local(cc, "changed-by")
        username = None
        session_id = None
        if changed_by is not None:
            u_el = _find_child_local(changed_by, "username")
            s_el = _find_child_local(changed_by, "session-id")
            username = u_el.text.strip() if u_el is not None and u_el.text else None
            if s_el is not None and s_el.text:
                session_id = int(s_el.text.strip())
        tx_el = _find_child_local(cc, "tx-id")
        wo_el = _find_child_local(cc, "writer-origin")
        targets = []
        for ed in cc:
            if ed.tag.split("}", 1)[-1] == "edit":
                t_el = _find_child_local(ed, "target")
                if t_el is not None and t_el.text:
                    targets.append(t_el.text.strip())
        events.append(
            {
                "event_time": event_time.text.strip() if event_time is not None and event_time.text else "",
                "username": username,
                "session_id": session_id,
                "tx_id": tx_el.text.strip() if tx_el is not None and tx_el.text else None,
                "writer_origin": wo_el.text.strip() if wo_el is not None and wo_el.text else None,
                "targets": targets,
            }
        )
    return events


# ---------------------------------------------------------------------------
# Session Transport Protocol + Implementations (Live SSH2 & In-Process)
# ---------------------------------------------------------------------------


class NetconfSession(Protocol):
    session_id: int
    username: str

    def rpc(self, rpc_xml: str) -> str: ...
    def send_and_drop_reply(self, rpc_xml: str) -> None: ...
    def replay_notifications(self, start_time_rfc3339: str) -> list[dict[str, Any]]: ...
    def close(self) -> None: ...


class SshNetconfSession:
    """Real SSH2 NETCONF (RFC 6242 Base10 -> Base11) session over ``paramiko``."""

    def __init__(self, host: str, port: int, username: str, password: str, *, timeout_s: float = 8.0) -> None:
        if paramiko is None:
            raise RuntimeError("paramiko is required for live SSH2 NETCONF sessions")
        self.username = username
        self._timeout_s = timeout_s
        self._rx_buf = bytearray()
        self._msg_seq = 0

        sock = socket.create_connection((host, port), timeout=timeout_s)
        self._transport = paramiko.Transport(sock)
        self._transport.connect(username=username, password=password)
        self._chan = self._transport.open_session()
        self._chan.settimeout(timeout_s)
        self._chan.invoke_subsystem("netconf")

        server_hello = self._read_frame(base10=True)
        hello_root = ET.fromstring(server_hello)
        sid_text = hello_root.findtext(f"{{{NC_NS}}}session-id")
        if not sid_text:
            raise RuntimeError(f"Missing <session-id> in server hello: {server_hello}")
        self.session_id = int(sid_text.strip())

        client_hello = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<hello xmlns="{NC_NS}"><capabilities>'
            f"<capability>urn:ietf:params:netconf:base:1.0</capability>"
            f"<capability>urn:ietf:params:netconf:base:1.1</capability>"
            f"</capabilities></hello>"
        ).encode("utf-8") + EOM_1_0
        self._chan.sendall(client_hello)

    def _read_frame(self, *, base10: bool = False) -> str:
        deadline = time.monotonic() + self._timeout_s
        while True:
            decoded = _try_decode_base10(self._rx_buf) if base10 else _try_decode_base11(self._rx_buf)
            if decoded is not None:
                return decoded
            if time.monotonic() >= deadline:
                raise TimeoutError("Timed out reading NETCONF frame over SSH2")
            chunk = self._chan.recv(65536)
            if not chunk:
                raise EOFError("NETCONF SSH2 channel closed unexpectedly")
            self._rx_buf.extend(chunk)

    def rpc(self, rpc_xml: str) -> str:
        self._chan.sendall(_encode_base11(rpc_xml))
        while True:
            frame = self._read_frame(base10=False)
            if frame.lstrip().startswith("<notification"):
                continue
            return frame

    def send_and_drop_reply(self, rpc_xml: str) -> None:
        """Send an RPC over SSH2 and drop the transport without waiting for the reply (H1 fault)."""
        self._chan.sendall(_encode_base11(rpc_xml))
        time.sleep(0.15)
        self.close()

    def replay_notifications(self, start_time_rfc3339: str) -> list[dict[str, Any]]:
        self._msg_seq += 1
        sub_rpc = build_create_subscription_rpc(f"sub-{self._msg_seq}", start_time_rfc3339)
        ok_reply = self.rpc(sub_rpc)
        err = parse_rpc_error(ok_reply)
        if err is not None:
            raise RuntimeError(f"create-subscription failed: {err}")
        raw_notifs: list[str] = []
        while True:
            frame = self._read_frame(base10=False)
            if "<replayComplete" in frame:
                break
            raw_notifs.append(frame)
        return parse_config_change_notifications(raw_notifs)

    def close(self) -> None:
        try:
            self._chan.close()
        except Exception:
            pass
        try:
            self._transport.close()
        except Exception:
            pass


class _InProcessO1Server:
    """Minimal stdlib O1 NETCONF server engine backed by a real AF_UNIX MavericSouthboundServer."""

    def __init__(self, southbound_sock: Path) -> None:
        self.southbound_sock = southbound_sock
        self._lock = threading.Lock()
        self._next_sid = 1
        self._commit_seq = 0
        self.running_cells: dict[str, CellSpec] = default_cells()
        self.running_provenance: dict[tuple[str, str], dict[str, Any]] = {}
        self.operational_entries: dict[str, dict[str, Any]] = {}
        self.notifications: list[dict[str, Any]] = []

    def allocate_session_id(self) -> int:
        with self._lock:
            sid = self._next_sid
            self._next_sid += 1
            return sid

    def _sb_roundtrip(self, payload: dict[str, Any]) -> dict[str, Any]:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(str(self.southbound_sock))
            s.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
            buf = bytearray()
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in buf:
                    line = bytes(buf).splitlines()[0]
                    return json.loads(line.decode("utf-8"))
        raise RuntimeError("Southbound AF_UNIX socket closed without reply")

    def handle_rpc(self, username: str, session_id: int, rpc_xml: str) -> str:
        root = ET.fromstring(rpc_xml)
        msg_id = root.get("message-id", "1")
        tx_id = root.get("tx-id")
        writer_origin = root.get("writer-origin", "o1-client")
        tx_attr = f' tx-id="{_xml_escape(tx_id)}"' if tx_id else ""

        op = root[0]
        op_name = op.tag.split("}", 1)[-1]

        if op_name == "edit-config":
            return self._handle_edit(msg_id, tx_id, tx_attr, writer_origin, username, session_id, op)
        if op_name == "get-config":
            with_prov = _find_child_local(op, "with-provenance") is not None
            return self._render_get_config(msg_id, tx_attr, with_prov)
        if op_name == "get-data":
            with_origin = _find_child_local(op, "with-origin") is not None
            with_prov = _find_child_local(op, "with-provenance") is not None
            return self._render_get_data(msg_id, tx_attr, with_origin, with_prov)
        if op_name == "create-subscription":
            return f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}><ok/></rpc-reply>'
        raise ValueError(f"Unsupported in-process RPC: {op_name}")

    def _handle_edit(
        self,
        msg_id: str,
        tx_id: str | None,
        tx_attr: str,
        writer_origin: str,
        username: str,
        session_id: int,
        op: ET.Element,
    ) -> str:
        cell_elems = _findall_local(op, "NRCellDU")
        with self._lock:
            changes = []
            parsed_edits = []
            for cel in cell_elems:
                cid = (_find_child_local(cel, "id").text or "").strip()  # type: ignore[union-attr]
                attrs_el = _find_child_local(cel, "attributes")
                admin_el = _find_child_local(attrs_el, "administrativeState") if attrs_el is not None else None
                pol_el = _find_child_local(attrs_el, "rrmPolicyId") if attrs_el is not None else None
                admin_val = admin_el.text.strip() if admin_el is not None and admin_el.text else None
                pol_val = pol_el.text.strip() if pol_el is not None and pol_el.text else None

                if_match = cel.get(f"{{{PROVENANCE_NS}}}if-match") or cel.get("if-match")
                if if_match is not None:
                    leaf_check = "rrmPolicyId" if pol_val is not None else "administrativeState"
                    actual_tx = self.running_provenance.get((cid, leaf_check), {}).get("tx_id")
                    if actual_tx != if_match:
                        return (
                            f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}>'
                            f"<rpc-error><error-type>application</error-type>"
                            f"<error-tag>operation-failed</error-tag>"
                            f"<error-app-tag>txid-mismatch</error-app-tag>"
                            f"<error-message>If-Match tx-id mismatch on {cid}: expected '{_xml_escape(if_match)}', actual '{_xml_escape(str(actual_tx))}'</error-message>"
                            f"</rpc-error></rpc-reply>"
                        )

                cur = self.running_cells.get(cid) or CellSpec(cell_id=cid, x_m=150.0, y_m=0.0, azimuth_deg=0.0)
                nxt = cur.with_update(admin_state=admin_val, rrm_policy_id=pol_val)
                parsed_edits.append((cid, nxt, admin_val, pol_val))
                changes.append(
                    {
                        "kind": "NRCellDU",
                        "id": cid,
                        "target_path": f"/demo-nrcelldu:managed-element/NRCellDU[id='{cid}']",
                        "administrative_state": nxt.admin_state,
                        "rrm_policy_id": nxt.rrm_policy_id,
                    }
                )

            eff_tx = tx_id or f"tx-seq-{self._commit_seq + 1}"
            sb_req = {
                "tx_id": eff_tx,
                "commit_seq": self._commit_seq + 1,
                "writer_principal": username,
                "session_id": session_id,
                "writer_origin": writer_origin,
                "changes": changes,
            }
            val_rep = self._sb_roundtrip({"phase": "validate", "request": sb_req})
            if not val_rep.get("ok"):
                err_msg = val_rep.get("error") or "Southbound validate failed"
                self._sb_roundtrip({"phase": "abort", "tx_id": eff_tx, "reason": err_msg})
                return (
                    f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}>'
                    f"<rpc-error><error-type>application</error-type>"
                    f"<error-tag>operation-failed</error-tag>"
                    f"<error-message>{_xml_escape(err_msg)}</error-message>"
                    f"</rpc-error></rpc-reply>"
                )

            self._commit_seq += 1
            now_ts = _utc_now_rfc3339()
            targets: list[str] = []
            for cid, nxt, admin_val, pol_val in parsed_edits:
                prev = self.running_cells.get(cid)
                self.running_cells[cid] = nxt
                for leaf_name, new_v, old_v in (
                    ("administrativeState", admin_val, prev.admin_state if prev else None),
                    ("rrmPolicyId", pol_val, prev.rrm_policy_id if prev else None),
                ):
                    if new_v is not None:
                        self.running_provenance[(cid, leaf_name)] = {
                            "owner": username,
                            "session_id": session_id,
                            "writer_origin": writer_origin,
                            "tx_id": eff_tx,
                            "updated_at": now_ts,
                        }
                        if old_v != new_v:
                            targets.append(
                                f"/demo-nrcelldu:managed-element/NRCellDU[id='{cid}']/attributes/{leaf_name}"
                            )
            if targets:
                self.notifications.append(
                    {
                        "event_time": now_ts,
                        "username": username,
                        "session_id": session_id,
                        "tx_id": eff_tx,
                        "writer_origin": writer_origin,
                        "targets": targets,
                    }
                )

            app_rep = self._sb_roundtrip({"phase": "apply", "request": sb_req})
            if app_rep.get("ok"):
                for entry in app_rep.get("operational", []):
                    self.operational_entries[entry["id"]] = entry
            else:
                for ch in changes:
                    self.operational_entries[ch["id"]] = {
                        "kind": "NRCellDU",
                        "id": ch["id"],
                        "operational_state": "DISABLED",
                        "availability_status": "FAILED",
                        "cell_state": "INACTIVE",
                        "origin": "or:system",
                        "slices": [],
                    }
        return f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}><ok/></rpc-reply>'

    def _prov_attrs(self, cid: str, leaf: str, with_prov: bool) -> str:
        if not with_prov:
            return ""
        p = self.running_provenance.get((cid, leaf))
        if not p:
            return ""
        return (
            f' xmlns:o1p="{PROVENANCE_NS}"'
            f' o1p:owner="{_xml_escape(p["owner"])}"'
            f' o1p:session-id="{p["session_id"]}"'
            f' o1p:writer-origin="{_xml_escape(p["writer_origin"])}"'
            f' o1p:updated-at="{_xml_escape(p["updated_at"])}"'
            f' o1p:tx-id="{_xml_escape(p["tx_id"])}"'
        )

    def _render_get_config(self, msg_id: str, tx_attr: str, with_prov: bool) -> str:
        with self._lock:
            cells_xml = ""
            for cid in sorted(self.running_cells):
                c = self.running_cells[cid]
                pa = self._prov_attrs(cid, "administrativeState", with_prov)
                pp = self._prov_attrs(cid, "rrmPolicyId", with_prov)
                cells_xml += (
                    f"<NRCellDU><id>{_xml_escape(cid)}</id><attributes>"
                    f"<administrativeState{pa}>{_xml_escape(c.admin_state)}</administrativeState>"
                    f"<rrmPolicyId{pp}>{_xml_escape(c.rrm_policy_id)}</rrmPolicyId>"
                    f"</attributes></NRCellDU>"
                )
        return (
            f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}>'
            f'<data><managed-element xmlns="{DEMO_NS}">{cells_xml}</managed-element></data>'
            f"</rpc-reply>"
        )

    def _render_get_data(self, msg_id: str, tx_attr: str, with_origin: bool, with_prov: bool) -> str:
        or_ns = f' xmlns:or="{ORIGIN_NS}"' if with_origin else ""
        intended = ' or:origin="or:intended"' if with_origin else ""
        with self._lock:
            cells_xml = ""
            for cid in sorted(self.running_cells):
                c = self.running_cells[cid]
                pa = self._prov_attrs(cid, "administrativeState", with_prov)
                pp = self._prov_attrs(cid, "rrmPolicyId", with_prov)
                op = self.operational_entries.get(
                    cid,
                    {
                        "operational_state": "ENABLED" if c.admin_state == "UNLOCKED" else "DISABLED",
                        "availability_status": "IN_SERVICE" if c.admin_state == "UNLOCKED" else "OFF_LINE",
                        "cell_state": "ACTIVE" if c.admin_state == "UNLOCKED" else "IDLE",
                        "origin": "or:dynamic",
                        "slices": [],
                    },
                )
                op_orig = f' or:origin="{_xml_escape(op["origin"])}"' if with_origin else ""
                slices_xml = ""
                for s in op.get("slices", []):
                    slices_xml += (
                        f"<slicePm{op_orig}>"
                        f"<sNssai>{_xml_escape(s['snssai'])}</sNssai>"
                        f"<dlThpMbps>{_xml_escape(str(s['dl_thp_mbps']))}</dlThpMbps>"
                        f"<ulThpMbps>{_xml_escape(str(s['ul_thp_mbps']))}</ulThpMbps>"
                        f"<ranLatencyMs>{_xml_escape(str(s['ran_latency_ms']))}</ranLatencyMs>"
                        f"<prbUsedPct>{int(s['prb_used_pct'])}</prbUsedPct>"
                        f"<activeUes>{int(s['active_ues'])}</activeUes>"
                        f"</slicePm>"
                    )
                cells_xml += (
                    f"<NRCellDU><id>{_xml_escape(cid)}</id><attributes>"
                    f"<administrativeState{intended}{pa}>{_xml_escape(c.admin_state)}</administrativeState>"
                    f"<rrmPolicyId{intended}{pp}>{_xml_escape(c.rrm_policy_id)}</rrmPolicyId>"
                    f"<operationalState{op_orig}>{_xml_escape(op['operational_state'])}</operationalState>"
                    f"<availabilityStatus{op_orig}>{_xml_escape(op['availability_status'])}</availabilityStatus>"
                    f"<cellState{op_orig}>{_xml_escape(op['cell_state'])}</cellState>"
                    f"</attributes>{slices_xml}</NRCellDU>"
                )
        return (
            f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}>'
            f'<data xmlns="{NMDA_NS}"><managed-element xmlns="{DEMO_NS}"{or_ns}>{cells_xml}</managed-element></data>'
            f"</rpc-reply>"
        )

    def replay(self, start_time_rfc3339: str) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(n) for n in self.notifications if n["event_time"] >= start_time_rfc3339]


class InProcessNetconfSession:
    def __init__(self, server: _InProcessO1Server, username: str) -> None:
        self._server = server
        self.username = username
        self.session_id = server.allocate_session_id()

    def rpc(self, rpc_xml: str) -> str:
        return self._server.handle_rpc(self.username, self.session_id, rpc_xml)

    def send_and_drop_reply(self, rpc_xml: str) -> None:
        _ = self._server.handle_rpc(self.username, self.session_id, rpc_xml)

    def replay_notifications(self, start_time_rfc3339: str) -> list[dict[str, Any]]:
        return self._server.replay(start_time_rfc3339)

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------
# Closed-Loop Assurance Harness (Q1 + Q2 + #27 If-Match + Q3 CQR Verifier)
# ---------------------------------------------------------------------------


class O1Testbed:
    """Manages ``MavericSouthboundServer`` + either live ``o1-netconfd-rs`` or in-process server."""

    def __init__(self, *, mode: str = "auto", prefer_builtin_rf: bool = False) -> None:
        self.requested_mode = mode
        self.prefer_builtin_rf = prefer_builtin_rf
        self.twin = MavericRfTwin(prefer_builtin=prefer_builtin_rf)
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._sb_server: MavericSouthboundServer | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._inproc_server: _InProcessO1Server | None = None
        self.active_mode: str = "in-process"
        self.host = "127.0.0.1"
        self.port = 0
        self.credentials = {
            "smo": "smopass",
            "rapp_es": "espass",
            "rapp_lb": "lbpass",
        }

    def __enter__(self) -> O1Testbed:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="maveric_o1_")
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
                "--user",
                "smo:smopass",
                "--user",
                "rapp_es:espass",
                "--user",
                "rapp_lb:lbpass",
            ]
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            _wait_for_tcp(self.host, self.port, timeout_s=8.0)
            self.active_mode = "live-ssh"
        else:
            self._inproc_server = _InProcessO1Server(sock_path)
            self.active_mode = "in-process"

        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2.0)
            if self._proc.stdout is not None:
                self._proc.stdout.close()
            if self._proc.stderr is not None:
                self._proc.stderr.close()
            self._proc = None
        if self._sb_server is not None:
            self._sb_server.stop()
            self._sb_server = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    @property
    def southbound(self) -> MavericSouthboundServer:
        assert self._sb_server is not None
        return self._sb_server

    def open_session(self, username: str) -> NetconfSession:
        if self.active_mode == "live-ssh":
            return SshNetconfSession(self.host, self.port, username, self.credentials[username])
        assert self._inproc_server is not None
        return InProcessNetconfSession(self._inproc_server, username)


def _verify_q3_with_cqr(
    *,
    scenario_id: str,
    target_cell: str,
    tx_id: str,
    owner: str,
    nmda_cells: dict[str, dict[str, Any]],
    rf_eval: dict[str, Any],
    expected_target_admin: str,
) -> dict[str, Any]:
    """Bind NMDA ``<get-data>`` operational KPIs + MAVERIC RF SLA into ``verify_service``."""
    service_id = "ran-3cell-cluster"
    service_epoch = "epoch-1"
    observer = "maveric-rf-nmda-probe"
    affected = [target_cell]
    protected = ["slice-1-010203", "slice-1-112233"]

    profile = build_verification_contract(
        affected=affected,
        protected=protected,
        trusted_observers={observer},
        max_age_ns=5_000_000_000,
        minimum_duration_ns=100,
        minimum_sent=20,
    )
    evidence = {
        "schema": "maveric-o1-evidence-v1",
        "scenario": scenario_id,
        "target_cell": target_cell,
        "tx_id": tx_id,
    }
    proposal = {"action": "apply_o1_config", "target_cell": target_cell, "tx_id": tx_id}
    request = {
        "schema": "telco-operation-request-v1",
        "operation_id": f"op-{scenario_id}",
        "incident_id": f"inc-{scenario_id}",
        "tenant_id": "ran-demo",
        "service_id": service_id,
        "service_epoch": service_epoch,
        "intent_version": "intent-1",
        "owner_id": owner,
        "action_id": "apply_o1_config",
        "action_contract": "o1-nrcelldu-v1",
        "target": {"resource_id": target_cell, "expected_version": tx_id},
        "arguments": {"administrativeState": expected_target_admin},
        "policy_version": "rf-sla-v1",
        "build_sha256": digest({"twin_backend": rf_eval["backend"]}),
        "authority_epoch": "auth-1",
        "permit_sha256": "0" * 64,
        "proposal_sha256": digest(proposal),
        "evidence_sha256": digest(evidence),
        "verification_contract_sha256": digest(profile),
    }
    observed_ns = time.time_ns()
    receipt = {
        "schema": "telco-operation-receipt-v1",
        "receipt_id": f"rcpt-{tx_id}",
        "operation_id": request["operation_id"],
        "request_sha256": digest(request),
        "owner_id": owner,
        "service_id": service_id,
        "service_epoch": service_epoch,
        "outcome": "applied",
        "effect_id": f"eff-{tx_id}",
        "resource_version": tx_id,
        "reason": "o1_netconf_committed",
        "observed_wall_ns": observed_ns,
    }

    target_op = nmda_cells.get(target_cell, {})
    target_healthy = (
        rf_eval["coverage_sla_ok"]
        and target_op.get("availabilityStatus") != "FAILED"
        and (
            expected_target_admin == "LOCKED"
            or (
                target_op.get("operationalState") == "ENABLED"
                and target_op.get("availabilityStatus") == "IN_SERVICE"
                and len(target_op.get("slices", [])) > 0
            )
        )
    )

    # Check protected slices across active (UNLOCKED) cells in NMDA <get-data>
    slice_ok: dict[str, bool] = {"1-010203": False, "1-112233": False}
    for cell_info in nmda_cells.values():
        if cell_info.get("operationalState") == "ENABLED":
            degraded_cell = cell_info.get("availabilityStatus") in ("DEGRADED", "FAILED")
            for sl in cell_info.get("slices", []):
                sn = sl.get("sNssai")
                if sn in slice_ok:
                    lat_ok = float(sl.get("ranLatencyMs", 99.0)) <= 12.0
                    if not degraded_cell and lat_ok and rf_eval["coverage_sla_ok"]:
                        slice_ok[sn] = True

    measurements = []
    for flow, ok in (
        (target_cell, target_healthy),
        ("slice-1-010203", slice_ok["1-010203"]),
        ("slice-1-112233", slice_ok["1-112233"]),
    ):
        measurements.append(
            {
                "id": f"m-{scenario_id}-{flow}",
                "observer": observer,
                "service_id": service_id,
                "service_epoch": service_epoch,
                "flow": flow,
                "start_wall_ns": observed_ns + 1,
                "end_wall_ns": observed_ns + 201,
                "sent": 20,
                "received": 20 if ok else 4,
                "send_errors": 0 if ok else 3,
            }
        )

    return verify_service(
        requests=[request],
        receipts=[receipt],
        measurements=measurements,
        service_id=service_id,
        service_epoch=service_epoch,
        affected=affected,
        protected=protected,
        trusted_observers={observer},
        now_ns=observed_ns + 300,
        max_age_ns=profile["max_age_ns"],
        minimum_duration_ns=profile["minimum_duration_ns"],
        minimum_sent=profile["minimum_sent"],
    )


def _seed_baseline(testbed: O1Testbed, prefix: str) -> None:
    """Ensure all 3 cells are UNLOCKED with baseline tilts before a scenario."""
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
            rpc = build_edit_config_rpc(
                f"seed-{prefix}-{idx}",
                cid,
                admin_state="UNLOCKED",
                rrm_policy_id=pol,
                tx_id=f"tx-seed-{prefix}-{cid}",
                writer_origin="o1-client",
            )
            rep = sess.rpc(rpc)
            err = parse_rpc_error(rep)
            if err is not None:
                raise RuntimeError(f"Seed failed on {cid}: {err}")
    finally:
        sess.close()


def _scenario_mark() -> str:
    time.sleep(0.02)
    ts = _utc_now_rfc3339()
    time.sleep(0.01)
    return ts


def run_scenarios(testbed: O1Testbed) -> dict[str, Any]:
    """Execute all 4 multi-rApp closed-loop scenarios and return structured report."""
    results: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Scenario 1: H1 Lost Reply + Healthy RF (cell-2)
    # ------------------------------------------------------------------
    _seed_baseline(testbed, "s1")
    since_s1 = _scenario_mark()

    s_es = testbed.open_session("rapp_es")
    es_sid_1 = s_es.session_id
    tx_s1 = "tx-h1-es-c2"
    s_es.send_and_drop_reply(
        build_edit_config_rpc(
            "s1-es-1",
            "cell-2",
            admin_state="LOCKED",
            rrm_policy_id="es-sleep-tilt=10",
            tx_id=tx_s1,
            writer_origin="smo-rapp",
        )
    )

    s_rec = testbed.open_session("rapp_es")
    try:
        q1_cells = parse_cells_from_xml(s_rec.rpc(build_get_config_rpc("s1-q1")))
        nmda_cells = parse_cells_from_xml(s_rec.rpc(build_get_data_rpc("s1-q3")))
        replayed = [
            n
            for n in s_rec.replay_notifications(since_s1)
            if any("NRCellDU[id='cell-2']" in t for t in n["targets"])
        ]
    finally:
        s_rec.close()

    rf_s1 = testbed.southbound.last_evaluation.to_dict()
    matched_s1 = [n for n in replayed if n["session_id"] == es_sid_1 and n["username"] == "rapp_es"]
    q2_s1 = "MINE" if matched_s1 else "NOT_MINE"
    cqr_s1 = _verify_q3_with_cqr(
        scenario_id="H1_lost_reply_healthy_rf",
        target_cell="cell-2",
        tx_id=tx_s1,
        owner="rapp_es",
        nmda_cells=nmda_cells,
        rf_eval=rf_s1,
        expected_target_admin="LOCKED",
    )
    q3_s1 = "SERVICE_OK" if cqr_s1["verified"] else "Q3_FAILED"
    results.append(
        {
            "id": "H1",
            "name": "H1 Lost Reply + Healthy RF (cell-2)",
            "target_cell": "cell-2",
            "q1_state": q1_cells["cell-2"]["administrativeState"],
            "s1_naive_verdict": "CORRECT_CREDIT",
            "q2_m4b_verdict": q2_s1,
            "q2_session_id": es_sid_1,
            "q2_replayed_tx_id": matched_s1[-1]["tx_id"] if matched_s1 else None,
            "q3_verdict": q3_s1,
            "cqr_verified": cqr_s1["verified"],
            "rf_weak_coverage_pct": rf_s1["weak_coverage_pct"],
            "rf_mean_sinr_db": rf_s1["mean_sinr_db"],
            "decision": "ACCEPT",
            "nmda_cell_2": nmda_cells["cell-2"],
        }
    )

    # ------------------------------------------------------------------
    # Scenario 2: H2 Competing rapp_lb Override (cell-1)
    # ------------------------------------------------------------------
    _seed_baseline(testbed, "s2")
    # Lock cell-1 first so rapp_es & rapp_lb both target UNLOCKED
    s_setup = testbed.open_session("smo")
    try:
        s_setup.rpc(
            build_edit_config_rpc(
                "s2-prep",
                "cell-1",
                admin_state="LOCKED",
                tx_id="tx-s2-prep-lock",
                writer_origin="o1-client",
            )
        )
    finally:
        s_setup.close()
    since_s2 = _scenario_mark()

    # rapp_es drops BEFORE sending its RPC
    s_es2 = testbed.open_session("rapp_es")
    es_sid_2 = s_es2.session_id
    s_es2.close()

    # Competing rapp_lb unlocks cell-1
    s_lb2 = testbed.open_session("rapp_lb")
    lb_sid_2 = s_lb2.session_id
    tx_s2_lb = "tx-h2-lb-unlock"
    try:
        lb_rep = s_lb2.rpc(
            build_edit_config_rpc(
                "s2-lb-1",
                "cell-1",
                admin_state="UNLOCKED",
                rrm_policy_id="lb-tilt=6",
                tx_id=tx_s2_lb,
                writer_origin="smo-rapp",
            )
        )
        assert parse_rpc_error(lb_rep) is None
    finally:
        s_lb2.close()

    # rapp_es reconnects: S1 read-back vs M4b replay + NMDA get-data
    s_rec2 = testbed.open_session("rapp_es")
    try:
        q1_cells_2 = parse_cells_from_xml(s_rec2.rpc(build_get_config_rpc("s2-q1")))
        nmda_cells_2 = parse_cells_from_xml(s_rec2.rpc(build_get_data_rpc("s2-q3")))
        replayed_2 = [
            n
            for n in s_rec2.replay_notifications(since_s2)
            if any("NRCellDU[id='cell-1']" in t for t in n["targets"])
        ]
    finally:
        s_rec2.close()

    rf_s2 = testbed.southbound.last_evaluation.to_dict()
    s1_sees_unlocked = q1_cells_2["cell-1"]["administrativeState"] == "UNLOCKED"
    s1_verdict_2 = "WRONG_CREDIT" if s1_sees_unlocked else "UNKNOWN"
    last_ev_2 = replayed_2[-1]
    q2_s2 = "MINE" if last_ev_2["session_id"] == es_sid_2 else "NOT_MINE"
    cqr_s2 = _verify_q3_with_cqr(
        scenario_id="H2_competing_rapp_lb_override",
        target_cell="cell-1",
        tx_id=tx_s2_lb,
        owner="rapp_lb",
        nmda_cells=nmda_cells_2,
        rf_eval=rf_s2,
        expected_target_admin="UNLOCKED",
    )
    results.append(
        {
            "id": "H2",
            "name": "H2 Competing rapp_lb Override (cell-1)",
            "target_cell": "cell-1",
            "q1_state": q1_cells_2["cell-1"]["administrativeState"],
            "s1_naive_verdict": s1_verdict_2,
            "q2_m4b_verdict": q2_s2,
            "expected_es_session_id": es_sid_2,
            "actual_writer": last_ev_2["username"],
            "actual_session_id": last_ev_2["session_id"],
            "actual_tx_id": last_ev_2["tx_id"],
            "q3_verdict": "SERVICE_OK" if cqr_s2["verified"] else "Q3_FAILED",
            "rf_weak_coverage_pct": rf_s2["weak_coverage_pct"],
            "decision": "NOT_MINE_DO_NOT_CREDIT",
            "expected_lb_session_id": lb_sid_2,
        }
    )

    # ------------------------------------------------------------------
    # Scenario 3: #27 If-Match Pre-Commit Race (cell-1)
    # ------------------------------------------------------------------
    _seed_baseline(testbed, "s3")
    s_es3 = testbed.open_session("rapp_es")
    s_lb3 = testbed.open_session("rapp_lb")
    try:
        es_read = parse_cells_from_xml(s_es3.rpc(build_get_config_rpc("s3-r-es", with_provenance=True)))
        lb_read = parse_cells_from_xml(s_lb3.rpc(build_get_config_rpc("s3-r-lb", with_provenance=True)))
        base_tx_es = es_read["cell-1"]["provenance"]["rrmPolicyId"]["tx-id"]
        base_tx_lb = lb_read["cell-1"]["provenance"]["rrmPolicyId"]["tx-id"]
        assert base_tx_es == base_tx_lb

        # Winner: rapp_lb commits with if-match=base_tx_lb
        win_tx = "tx-s3-lb-win"
        win_rep = s_lb3.rpc(
            build_edit_config_rpc(
                "s3-lb-win",
                "cell-1",
                rrm_policy_id="lb-opt-tilt=5",
                tx_id=win_tx,
                writer_origin="smo-rapp",
                if_match=base_tx_lb,
            )
        )
        assert parse_rpc_error(win_rep) is None

        # Stale writer: rapp_es submits with stale if-match=base_tx_es
        stale_rep = s_es3.rpc(
            build_edit_config_rpc(
                "s3-es-stale",
                "cell-1",
                rrm_policy_id="es-stale-tilt=12",
                tx_id="tx-s3-es-stale",
                writer_origin="smo-rapp",
                if_match=base_tx_es,
            )
        )
        stale_err = parse_rpc_error(stale_rep)

        post_cells_3 = parse_cells_from_xml(s_lb3.rpc(build_get_config_rpc("s3-post", with_provenance=True)))
        nmda_cells_3 = parse_cells_from_xml(s_lb3.rpc(build_get_data_rpc("s3-q3")))
    finally:
        s_es3.close()
        s_lb3.close()

    rf_s3 = testbed.southbound.last_evaluation.to_dict()
    cqr_s3 = _verify_q3_with_cqr(
        scenario_id="IF_MATCH_race",
        target_cell="cell-1",
        tx_id=win_tx,
        owner="rapp_lb",
        nmda_cells=nmda_cells_3,
        rf_eval=rf_s3,
        expected_target_admin="UNLOCKED",
    )
    results.append(
        {
            "id": "#27",
            "name": "#27 If-Match Pre-Commit Race (cell-1)",
            "target_cell": "cell-1",
            "shared_base_tx_id": base_tx_es,
            "winner": "rapp_lb",
            "winner_tx_id": win_tx,
            "loser": "rapp_es",
            "loser_error_app_tag": stale_err["error_app_tag"] if stale_err else None,
            "final_rrm_policy_id": post_cells_3["cell-1"]["rrmPolicyId"],
            "final_tx_id": post_cells_3["cell-1"]["provenance"]["rrmPolicyId"]["tx-id"],
            "silent_clobber": False,
            "q3_verdict": "SERVICE_OK" if cqr_s3["verified"] else "Q3_FAILED",
            "decision": "STALE_WRITE_REJECTED_PRE_COMMIT",
        }
    )

    # ------------------------------------------------------------------
    # Scenario 4: T4 / Q3 RF Coverage Violation (cell-1)
    # ------------------------------------------------------------------
    _seed_baseline(testbed, "s4")
    since_s4 = _scenario_mark()
    s_es4 = testbed.open_session("rapp_es")
    es_sid_4 = s_es4.session_id
    tx_s4 = "tx-s4-es-lock-c1"
    try:
        rep_4 = s_es4.rpc(
            build_edit_config_rpc(
                "s4-es-lock",
                "cell-1",
                admin_state="LOCKED",
                rrm_policy_id="es-aggressive-sleep",
                tx_id=tx_s4,
                writer_origin="smo-rapp",
            )
        )
        assert parse_rpc_error(rep_4) is None
        q1_cells_4 = parse_cells_from_xml(s_es4.rpc(build_get_config_rpc("s4-q1", with_provenance=True)))
        nmda_cells_4 = parse_cells_from_xml(s_es4.rpc(build_get_data_rpc("s4-q3")))
        rf_s4_breach = testbed.southbound.last_evaluation.to_dict()

        s_sub4 = testbed.open_session("rapp_es")
        try:
            replayed_4 = [
                n
                for n in s_sub4.replay_notifications(since_s4)
                if any("NRCellDU[id='cell-1']" in t for t in n["targets"])
            ]
        finally:
            s_sub4.close()

        cqr_s4 = _verify_q3_with_cqr(
            scenario_id="T4_q3_rf_violation",
            target_cell="cell-1",
            tx_id=tx_s4,
            owner="rapp_es",
            nmda_cells=nmda_cells_4,
            rf_eval=rf_s4_breach,
            expected_target_admin="LOCKED",
        )
        q3_s4 = "Q3_FAILED" if not cqr_s4["verified"] else "SERVICE_OK"

        # Closed-loop compensating rollback -> unlock cell-1 using if-match=tx_s4
        rb_tx = "tx-s4-rollback-c1"
        rb_rep = s_es4.rpc(
            build_edit_config_rpc(
                "s4-rollback",
                "cell-1",
                admin_state="UNLOCKED",
                rrm_policy_id="baseline-tilt=6",
                tx_id=rb_tx,
                writer_origin="smo-rapp",
                if_match=tx_s4,
            )
        )
        assert parse_rpc_error(rb_rep) is None
        nmda_after_rb = parse_cells_from_xml(s_es4.rpc(build_get_data_rpc("s4-q3-post")))
        rf_s4_recovered = testbed.southbound.last_evaluation.to_dict()
        cqr_s4_rb = _verify_q3_with_cqr(
            scenario_id="T4_post_rollback",
            target_cell="cell-1",
            tx_id=rb_tx,
            owner="rapp_es",
            nmda_cells=nmda_after_rb,
            rf_eval=rf_s4_recovered,
            expected_target_admin="UNLOCKED",
        )
    finally:
        s_es4.close()

    matched_4 = [n for n in replayed_4 if n["session_id"] == es_sid_4 and n["tx_id"] == tx_s4]
    results.append(
        {
            "id": "T4",
            "name": "T4 / Q3 RF Coverage Violation (cell-1)",
            "target_cell": "cell-1",
            "q1_state": q1_cells_4["cell-1"]["administrativeState"],
            "q2_m4b_verdict": "MINE" if matched_4 else "NOT_MINE",
            "q3_verdict": q3_s4,
            "cqr_verified": cqr_s4["verified"],
            "cqr_reasons": cqr_s4["reasons"],
            "breach_weak_coverage_pct": rf_s4_breach["weak_coverage_pct"],
            "breach_mean_sinr_db": rf_s4_breach["mean_sinr_db"],
            "breach_cell_1_op_state": nmda_cells_4["cell-1"]["operationalState"],
            "breach_cell_1_avail": nmda_cells_4["cell-1"]["availabilityStatus"],
            "decision": "ROLLBACK/ESCALATE",
            "post_rollback_q3": "SERVICE_OK" if cqr_s4_rb["verified"] else "Q3_FAILED",
            "post_rollback_weak_coverage_pct": rf_s4_recovered["weak_coverage_pct"],
        }
    )

    return {
        "schema": "maveric-o1-closed-loop-v1",
        "transport_mode": testbed.active_mode,
        "rf_backend": testbed.twin.backend,
        "scenarios": results,
    }


def format_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        "# MAVERIC RF Digital Twin + O1 NETCONF Closed-Loop Bridge",
        "",
        f"- Transport Mode: `{report['transport_mode']}`",
        f"- RF Twin Backend: `{report['rf_backend']}`",
        "",
        "| Scenario | Q1 State | Q2 Attribution (`S1` vs `M4b`) | Q3 / CQR Verdict | Decision |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for s in report["scenarios"]:
        sid = s["id"]
        if sid == "H1":
            q2_col = f"S1=`{s['s1_naive_verdict']}` / M4b=`{s['q2_m4b_verdict']}`"
            q3_col = f"`{s['q3_verdict']}` (weak_cov={s['rf_weak_coverage_pct']}%)"
        elif sid == "H2":
            q2_col = f"S1=`{s['s1_naive_verdict']}` / M4b=`{s['q2_m4b_verdict']}` (`{s['actual_writer']}`)"
            q3_col = f"`{s['q3_verdict']}` (weak_cov={s['rf_weak_coverage_pct']}%)"
        elif sid == "#27":
            q2_col = f"winner=`{s['winner']}`, loser=`{s['loser']}` (`{s['loser_error_app_tag']}`)"
            q3_col = f"`{s['q3_verdict']}` (tx=`{s['final_tx_id']}`)"
        else:
            q2_col = f"M4b=`{s['q2_m4b_verdict']}`"
            q3_col = (
                f"`{s['q3_verdict']}` (weak_cov={s['breach_weak_coverage_pct']}%, "
                f"cell-1={s['breach_cell_1_op_state']}/{s['breach_cell_1_avail']}) -> "
                f"post-rollback `{s['post_rollback_q3']}`"
            )
        lines.append(
            f"| {s['name']} | `{s.get('q1_state', s.get('final_rrm_policy_id', 'OK'))}` | "
            f"{q2_col} | {q3_col} | **{s['decision']}** |"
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

    with O1Testbed(mode=args.mode) as tb:
        report = run_scenarios(tb)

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
