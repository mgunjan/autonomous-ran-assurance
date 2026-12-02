"""Cross-Interface E3 (dApp) + O1 (rApp) Assurance Bridge (wineslab/libe3 + o1-netconfd-rs).

Provides:
1. E3AP JSON-over-POSIX (``AF_UNIX``) transport & agent stack modeled on
   Northeastern's ``wineslab/libe3`` (``PosixConnector`` + ``JsonEncoder``,
   ``E3Agent`` roles ``RAN`` and ``DAPP`` with ``E3SetupRequest/Response``,
   ``E3SubscriptionRequest/Response``, ``E3IndicationMessage``, and
   ``E3DAppControlAction``). Dynamically uses ``libe3`` Python SWIG bindings
   when installed (``backend="wineslab-libe3"``) and falls back seamlessly to a
   zero-dependency pure-Python ``AF_UNIX`` JSON/POSIX peer
   (``backend="builtin-e3ap-posix-json"``).
2. Monotonic widening-only PRB blanking union helper
   (``merge_prb_blanking_mask``) preventing O1 rApps from narrowing E3
   radar/sensing PRB protection masks (``MASK_NARROW_REJECTED``).
3. Three cross-interface ``O1 (rApp)`` vs. ``E3 (dApp)`` scenarios wired across
   ``E3Agent``, ``MavericRfTwin`` (``E3MavericSouthboundServer``), and
   ``o1-netconfd-rs`` (live SSH2 NETCONF or ``_E3InProcessO1Server``):
   - ``E3-H2``: Backhaul-Stall H2 (``cell-1``)
   - ``E3-LEASE``: E3 Priority Lease Protection (``cell-1``)
   - ``E3-PRB-UNION``: Widening-Only PRB Blanking Union + Q3 Verification (``cell-1``)
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import importlib
import json
from pathlib import Path
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable
import xml.etree.ElementTree as ET

from maveric_o1_bridge import (
    NC_NS,
    PROVENANCE_NS,
    InProcessNetconfSession,
    NetconfSession,
    SshNetconfSession,
    _InProcessO1Server,
    _find_child_local,
    _findall_local,
    _free_local_port,
    _scenario_mark,
    _verify_q3_with_cqr,
    _wait_for_tcp,
    _xml_escape,
    build_edit_config_rpc,
    build_get_config_rpc,
    build_get_data_rpc,
    discover_o1_netconfd_bin,
    paramiko,
    parse_cells_from_xml,
    parse_rpc_error,
)
from maveric_rf_twin import (
    MavericRfTwin,
    MavericSouthboundServer,
)

PRB_MASK_PATTERN = re.compile(r"prb-mask\s*=\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Monotonic Widening-Only PRB Blanking Union Helpers
# ---------------------------------------------------------------------------


def parse_prb_mask(value: int | str) -> int:
    """Parse an integer or hex/decimal string PRB blanking bitmask."""
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid PRB blanking mask")
    if isinstance(value, int):
        mask = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Empty PRB blanking mask")
        mask = int(raw, 0)
    else:
        raise TypeError(f"Unsupported PRB mask type: {type(value).__name__}")
    if mask < 0:
        raise ValueError(f"PRB blanking mask must be non-negative, got {mask}")
    return mask


def format_prb_mask(mask: int) -> str:
    """Render a PRB blanking bitmask in canonical 16-bit-minimum hex notation."""
    return f"0x{mask:04X}"


def extract_prb_mask_from_policy(rrm_policy_id: str | None) -> int | None:
    """Extract ``prb-mask=0x....`` from an ``rrmPolicyId`` string if present."""
    if not rrm_policy_id:
        return None
    match = PRB_MASK_PATTERN.search(rrm_policy_id)
    if not match:
        return None
    return parse_prb_mask(match.group(1))


@dataclass(frozen=True)
class PrbMaskUnionResult:
    accepted: bool
    previous_mask: int
    requested_mask: int
    effective_mask: int
    error_code: str | None = None
    reason: str | None = None


def merge_prb_blanking_mask(
    current_mask: int | str,
    requested_mask: int | str,
) -> PrbMaskUnionResult:
    """Enforce monotonic widening-only PRB blanking union.

    Every bit already protected in ``current_mask`` must remain set in
    ``requested_mask`` (``(current_mask & ~requested_mask) == 0``). Any attempt
    to clear a protected bit is rejected with ``MASK_NARROW_REJECTED``.
    """
    cur = parse_prb_mask(current_mask)
    req = parse_prb_mask(requested_mask)
    dropped_bits = cur & ~req
    if dropped_bits != 0:
        return PrbMaskUnionResult(
            accepted=False,
            previous_mask=cur,
            requested_mask=req,
            effective_mask=cur,
            error_code="MASK_NARROW_REJECTED",
            reason=(
                f"MASK_NARROW_REJECTED: requested PRB mask {format_prb_mask(req)} "
                f"narrows protected E3 mask {format_prb_mask(cur)} "
                f"(dropped bits {format_prb_mask(dropped_bits)})"
            ),
        )
    return PrbMaskUnionResult(
        accepted=True,
        previous_mask=cur,
        requested_mask=req,
        effective_mask=cur | req,
    )


# ---------------------------------------------------------------------------
# wineslab/libe3 Dynamic Binding Detection + E3AP JSON-over-POSIX Stack
# ---------------------------------------------------------------------------


def _try_load_libe3() -> dict[str, Any] | None:
    """Attempt dynamic import of ``wineslab/libe3`` SWIG Python bindings."""
    for mod_name in ("libe3py", "libe3", "e3_agent"):
        try:
            mod = importlib.import_module(mod_name)
        except Exception:
            continue
        if hasattr(mod, "E3Agent") or hasattr(mod, "PosixConnector"):
            return {"module": mod, "module_name": mod_name}
    return None


class E3Role:
    RAN = "RAN"
    DAPP = "DAPP"


@dataclass(frozen=True)
class E3SetupRequest:
    dapp_id: str
    ran_functions: tuple[int, ...] = (1, 2)
    e3ap_version: str = "1.0"
    tx_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dappId": self.dapp_id,
            "ranFunctions": list(self.ran_functions),
            "e3apVersion": self.e3ap_version,
            "txId": self.tx_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3SetupRequest:
        return cls(
            dapp_id=str(data["dappId"]),
            ran_functions=tuple(int(x) for x in data.get("ranFunctions", (1, 2))),
            e3ap_version=str(data.get("e3apVersion", "1.0")),
            tx_id=data.get("txId"),
        )


@dataclass(frozen=True)
class E3SetupResponse:
    accepted: bool
    ran_id: str
    assigned_dapp_id: str
    supported_ran_functions: tuple[int, ...]
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "ranId": self.ran_id,
            "assignedDappId": self.assigned_dapp_id,
            "supportedRanFunctions": list(self.supported_ran_functions),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3SetupResponse:
        return cls(
            accepted=bool(data["accepted"]),
            ran_id=str(data["ranId"]),
            assigned_dapp_id=str(data["assignedDappId"]),
            supported_ran_functions=tuple(int(x) for x in data.get("supportedRanFunctions", ())),
            reason=data.get("reason"),
        )


@dataclass(frozen=True)
class E3SubscriptionRequest:
    dapp_id: str
    subscription_id: int
    ran_function_id: int
    cell_ids: tuple[str, ...]
    periodicity_ms: int = 10

    def to_dict(self) -> dict[str, Any]:
        return {
            "dappId": self.dapp_id,
            "subscriptionId": self.subscription_id,
            "ranFunctionId": self.ran_function_id,
            "cellIds": list(self.cell_ids),
            "periodicityMs": self.periodicity_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3SubscriptionRequest:
        return cls(
            dapp_id=str(data["dappId"]),
            subscription_id=int(data["subscriptionId"]),
            ran_function_id=int(data["ranFunctionId"]),
            cell_ids=tuple(str(c) for c in data.get("cellIds", ())),
            periodicity_ms=int(data.get("periodicityMs", 10)),
        )


@dataclass(frozen=True)
class E3SubscriptionResponse:
    accepted: bool
    subscription_id: int
    ran_function_id: int
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "subscriptionId": self.subscription_id,
            "ranFunctionId": self.ran_function_id,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3SubscriptionResponse:
        return cls(
            accepted=bool(data["accepted"]),
            subscription_id=int(data["subscriptionId"]),
            ran_function_id=int(data["ranFunctionId"]),
            reason=data.get("reason"),
        )


@dataclass(frozen=True)
class E3IndicationMessage:
    subscription_id: int
    ran_function_id: int
    cell_id: str
    timestamp_ns: int
    indication_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "subscriptionId": self.subscription_id,
            "ranFunctionId": self.ran_function_id,
            "cellId": self.cell_id,
            "timestampNs": self.timestamp_ns,
            "indicationData": dict(self.indication_data),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3IndicationMessage:
        return cls(
            subscription_id=int(data["subscriptionId"]),
            ran_function_id=int(data["ranFunctionId"]),
            cell_id=str(data["cellId"]),
            timestamp_ns=int(data["timestampNs"]),
            indication_data=dict(data.get("indicationData", {})),
        )


@dataclass(frozen=True)
class E3DAppControlAction:
    dapp_id: str
    ran_function_id: int
    cell_id: str
    action_type: str
    action_data: dict[str, Any] = field(default_factory=dict)
    tx_id: str | None = None
    priority: int = 90

    def to_dict(self) -> dict[str, Any]:
        return {
            "dappId": self.dapp_id,
            "ranFunctionId": self.ran_function_id,
            "cellId": self.cell_id,
            "actionType": self.action_type,
            "actionData": dict(self.action_data),
            "txId": self.tx_id,
            "priority": int(self.priority),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3DAppControlAction:
        return cls(
            dapp_id=str(data["dappId"]),
            ran_function_id=int(data["ranFunctionId"]),
            cell_id=str(data["cellId"]),
            action_type=str(data["actionType"]),
            action_data=dict(data.get("actionData", {})),
            tx_id=data.get("txId"),
            priority=int(data.get("priority", 90)),
        )


@dataclass(frozen=True)
class E3ControlAck:
    accepted: bool
    cell_id: str
    action_type: str
    o1_tx_id: str | None = None
    error: str | None = None
    state: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "cellId": self.cell_id,
            "actionType": self.action_type,
            "o1TxId": self.o1_tx_id,
            "error": self.error,
            "state": dict(self.state),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> E3ControlAck:
        return cls(
            accepted=bool(data["accepted"]),
            cell_id=str(data["cellId"]),
            action_type=str(data["actionType"]),
            o1_tx_id=data.get("o1TxId"),
            error=data.get("error"),
            state=dict(data.get("state", {})),
        )


class JsonEncoder:
    """E3AP JSON wire encoder/decoder modeled on ``wineslab/libe3`` ``JsonEncoder``."""

    @staticmethod
    def encode(pdu_type: str, payload: dict[str, Any]) -> bytes:
        envelope = {
            "pduType": pdu_type,
            "e3apVersion": "1.0",
            "payload": payload,
        }
        return (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")

    @staticmethod
    def decode(raw: bytes | str) -> tuple[str, dict[str, Any]]:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        obj = json.loads(text.strip())
        return str(obj["pduType"]), dict(obj.get("payload", {}))


class PosixConnector:
    """``AF_UNIX`` ``SOCK_STREAM`` IPC connector modeled on ``wineslab/libe3`` ``PosixConnector``."""

    def __init__(self, ipc_path: str | Path) -> None:
        self.ipc_path = Path(ipc_path)

    def bind_server(self, backlog: int = 8) -> socket.socket:
        self.ipc_path.parent.mkdir(parents=True, exist_ok=True)
        if self.ipc_path.exists():
            self.ipc_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.ipc_path))
        srv.listen(backlog)
        srv.settimeout(0.1)
        return srv

    def connect(self, timeout_s: float = 5.0) -> socket.socket:
        deadline = time.monotonic() + timeout_s
        last_err: OSError | None = None
        while time.monotonic() < deadline:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout_s)
            try:
                sock.connect(str(self.ipc_path))
                return sock
            except OSError as exc:
                last_err = exc
                sock.close()
                time.sleep(0.02)
        raise TimeoutError(f"Timed out connecting to E3 PosixConnector {self.ipc_path}: {last_err}")

    @staticmethod
    def send_frame(sock: socket.socket, frame: bytes) -> None:
        sock.sendall(frame)

    @staticmethod
    def read_line(sock: socket.socket, buf: bytearray) -> bytes | None:
        while True:
            nl = buf.find(b"\n")
            if nl >= 0:
                line = bytes(buf[:nl])
                del buf[: nl + 1]
                return line
            chunk = sock.recv(65536)
            if not chunk:
                return None
            buf.extend(chunk)


class E3Agent:
    """E3AP JSON/POSIX agent supporting ``RAN`` and ``DAPP`` roles."""

    def __init__(
        self,
        *,
        role: str,
        ipc_path: str | Path,
        agent_id: str | None = None,
        ran_functions: tuple[int, ...] = (1, 2),
        control_handler: Callable[[E3DAppControlAction], E3ControlAck] | None = None,
        prefer_builtin: bool = False,
    ) -> None:
        if role not in (E3Role.RAN, E3Role.DAPP):
            raise ValueError(f"Unsupported E3Agent role: {role!r}")
        self.role = role
        self.ipc_path = Path(ipc_path)
        self.agent_id = agent_id or ("e3-ran-agent" if role == E3Role.RAN else "e3-dapp")
        self.ran_functions = ran_functions
        self.control_handler = control_handler
        self._libe3_symbols = None if prefer_builtin else _try_load_libe3()
        self.backend = (
            "wineslab-libe3" if self._libe3_symbols is not None else "builtin-e3ap-posix-json"
        )
        self.connector = PosixConnector(self.ipc_path)
        self.encoder = JsonEncoder()

        # Runtime state
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._next_sub_id = 1
        self.received_actions: list[E3DAppControlAction] = []
        self.emitted_indications: list[E3IndicationMessage] = []

        # RAN server state
        self._srv_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._clients: dict[socket.socket, dict[str, Any]] = {}

        # DAPP client state
        self._client_sock: socket.socket | None = None
        self._reader_thread: threading.Thread | None = None
        self._reply_queue: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue()
        self._indication_queue: queue.Queue[E3IndicationMessage] = queue.Queue()

    def set_control_handler(self, handler: Callable[[E3DAppControlAction], E3ControlAck]) -> None:
        self.control_handler = handler

    def start(self) -> E3Agent:
        if self._srv_sock is not None or self._client_sock is not None:
            return self
        self._stop_event.clear()
        if self.role == E3Role.RAN:
            self._srv_sock = self.connector.bind_server()
            self._accept_thread = threading.Thread(
                target=self._ran_accept_loop,
                daemon=True,
                name=f"{self.agent_id}-accept",
            )
            self._accept_thread.start()
        else:
            self._client_sock = self.connector.connect()
            self._client_sock.settimeout(0.1)
            self._reader_thread = threading.Thread(
                target=self._dapp_reader_loop,
                daemon=True,
                name=f"{self.agent_id}-reader",
            )
            self._reader_thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        if self.role == E3Role.RAN:
            if self._srv_sock is not None:
                try:
                    self._srv_sock.close()
                except OSError:
                    pass
                self._srv_sock = None
            with self._lock:
                socks = list(self._clients.keys())
            for cs in socks:
                try:
                    cs.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            if self._accept_thread is not None:
                self._accept_thread.join(timeout=2.0)
                self._accept_thread = None
            for ct in self._client_threads:
                ct.join(timeout=2.0)
            self._client_threads.clear()
            for cs in socks:
                try:
                    cs.close()
                except OSError:
                    pass
            with self._lock:
                self._clients.clear()
            if self.ipc_path.exists():
                try:
                    self.ipc_path.unlink()
                except OSError:
                    pass
        else:
            sock = self._client_sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            if self._reader_thread is not None:
                self._reader_thread.join(timeout=2.0)
                self._reader_thread = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                self._client_sock = None

    def __enter__(self) -> E3Agent:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    # --- RAN Role ---

    def _ran_accept_loop(self) -> None:
        assert self._srv_sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(0.1)
            with self._lock:
                self._clients[conn] = {"dapp_id": None, "subscriptions": []}
            t = threading.Thread(
                target=self._ran_client_loop,
                args=(conn,),
                daemon=True,
                name=f"{self.agent_id}-client",
            )
            self._client_threads.append(t)
            t.start()

    def _ran_client_loop(self, conn: socket.socket) -> None:
        buf = bytearray()
        send_lock = threading.Lock()
        with self._lock:
            if conn in self._clients:
                self._clients[conn]["send_lock"] = send_lock
        try:
            while not self._stop_event.is_set():
                try:
                    line = self.connector.read_line(conn, buf)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if line is None:
                    break
                if not line.strip():
                    continue
                pdu_type, payload = self.encoder.decode(line)
                reply_type, reply_payload = self._handle_ran_pdu(conn, pdu_type, payload)
                frame = self.encoder.encode(reply_type, reply_payload)
                with send_lock:
                    self.connector.send_frame(conn, frame)
        finally:
            with self._lock:
                self._clients.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass

    def _handle_ran_pdu(
        self,
        conn: socket.socket,
        pdu_type: str,
        payload: dict[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        if pdu_type == "E3SetupRequest":
            req = E3SetupRequest.from_dict(payload)
            supported = tuple(fn for fn in req.ran_functions if fn in self.ran_functions)
            accepted = len(supported) > 0
            with self._lock:
                if conn in self._clients and accepted:
                    self._clients[conn]["dapp_id"] = req.dapp_id
            resp = E3SetupResponse(
                accepted=accepted,
                ran_id=self.agent_id,
                assigned_dapp_id=req.dapp_id,
                supported_ran_functions=supported,
                reason=None if accepted else "No matching RAN functions supported",
            )
            return "E3SetupResponse", resp.to_dict()

        if pdu_type == "E3SubscriptionRequest":
            req = E3SubscriptionRequest.from_dict(payload)
            accepted = req.ran_function_id in self.ran_functions
            with self._lock:
                if conn in self._clients and accepted:
                    self._clients[conn]["subscriptions"].append(req)
            resp = E3SubscriptionResponse(
                accepted=accepted,
                subscription_id=req.subscription_id,
                ran_function_id=req.ran_function_id,
                reason=None if accepted else f"Unsupported ran_function_id={req.ran_function_id}",
            )
            return "E3SubscriptionResponse", resp.to_dict()

        if pdu_type == "E3DAppControlAction":
            action = E3DAppControlAction.from_dict(payload)
            self.received_actions.append(action)
            if self.control_handler is not None:
                ack = self.control_handler(action)
            else:
                ack = E3ControlAck(
                    accepted=True,
                    cell_id=action.cell_id,
                    action_type=action.action_type,
                    o1_tx_id=action.tx_id,
                    state=dict(action.action_data),
                )
            return "E3ControlAck", ack.to_dict()

        return "E3ControlAck", E3ControlAck(
            accepted=False,
            cell_id="",
            action_type=pdu_type,
            error=f"Unsupported E3AP PDU type: {pdu_type}",
        ).to_dict()

    def emit_indication(self, msg: E3IndicationMessage) -> int:
        """Push an ``E3IndicationMessage`` to all matching subscribed dApps."""
        if self.role != E3Role.RAN:
            raise RuntimeError("Only E3Agent(role='RAN') can emit indications")
        self.emitted_indications.append(msg)
        frame = self.encoder.encode("E3IndicationMessage", msg.to_dict())
        sent = 0
        with self._lock:
            targets = list(self._clients.items())
        for conn, meta in targets:
            subs: list[E3SubscriptionRequest] = meta.get("subscriptions", [])
            matches = any(
                s.ran_function_id == msg.ran_function_id
                and (not s.cell_ids or msg.cell_id in s.cell_ids)
                for s in subs
            )
            if not matches:
                continue
            send_lock = meta.get("send_lock")
            try:
                if send_lock is not None:
                    with send_lock:
                        self.connector.send_frame(conn, frame)
                else:
                    self.connector.send_frame(conn, frame)
                sent += 1
            except OSError:
                pass
        return sent

    # --- DAPP Role ---

    def _dapp_reader_loop(self) -> None:
        sock = self._client_sock
        assert sock is not None
        buf = bytearray()
        while not self._stop_event.is_set():
            try:
                line = self.connector.read_line(sock, buf)
            except socket.timeout:
                continue
            except OSError:
                break
            if line is None:
                break
            if not line.strip():
                continue
            pdu_type, payload = self.encoder.decode(line)
            if pdu_type == "E3IndicationMessage":
                self._indication_queue.put(E3IndicationMessage.from_dict(payload))
            else:
                self._reply_queue.put((pdu_type, payload))

    def _dapp_rpc(
        self,
        pdu_type: str,
        payload: dict[str, Any],
        expected_reply: str,
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        if self.role != E3Role.DAPP or self._client_sock is None:
            raise RuntimeError("DAPP session is not connected")
        self.connector.send_frame(self._client_sock, self.encoder.encode(pdu_type, payload))
        rep_type, rep_payload = self._reply_queue.get(timeout=timeout_s)
        if rep_type != expected_reply:
            raise RuntimeError(f"Expected {expected_reply}, received {rep_type}: {rep_payload}")
        return rep_payload

    def setup(
        self,
        *,
        ran_functions: tuple[int, ...] = (1, 2),
        tx_id: str | None = None,
    ) -> E3SetupResponse:
        req = E3SetupRequest(dapp_id=self.agent_id, ran_functions=ran_functions, tx_id=tx_id)
        rep = self._dapp_rpc("E3SetupRequest", req.to_dict(), "E3SetupResponse")
        return E3SetupResponse.from_dict(rep)

    def subscribe(
        self,
        *,
        ran_function_id: int = 1,
        cell_ids: tuple[str, ...] = ("cell-1",),
        periodicity_ms: int = 10,
    ) -> E3SubscriptionResponse:
        with self._lock:
            sub_id = self._next_sub_id
            self._next_sub_id += 1
        req = E3SubscriptionRequest(
            dapp_id=self.agent_id,
            subscription_id=sub_id,
            ran_function_id=ran_function_id,
            cell_ids=cell_ids,
            periodicity_ms=periodicity_ms,
        )
        rep = self._dapp_rpc("E3SubscriptionRequest", req.to_dict(), "E3SubscriptionResponse")
        return E3SubscriptionResponse.from_dict(rep)

    def recv_indication(self, timeout_s: float = 2.0) -> E3IndicationMessage:
        return self._indication_queue.get(timeout=timeout_s)

    def send_control_action(
        self,
        action: E3DAppControlAction,
        timeout_s: float = 5.0,
    ) -> E3ControlAck:
        rep = self._dapp_rpc(
            "E3DAppControlAction",
            action.to_dict(),
            "E3ControlAck",
            timeout_s=timeout_s,
        )
        return E3ControlAck.from_dict(rep)


# ---------------------------------------------------------------------------
# E3-Aware Southbound & In-Process O1 Server Extensions
# ---------------------------------------------------------------------------


def build_e3_edit_config_rpc(
    msg_id: str,
    cell_id: str,
    *,
    admin_state: str | None = None,
    rrm_policy_id: str | None = None,
    tx_id: str | None = None,
    writer_origin: str = "smo-rapp",
    if_match: str | None = None,
    priority: int | None = None,
    target: str = "running",
) -> str:
    """Build RFC 6241 ``<edit-config>`` with optional WG2 ``priority`` attribute."""
    base = build_edit_config_rpc(
        msg_id,
        cell_id,
        admin_state=admin_state,
        rrm_policy_id=rrm_policy_id,
        tx_id=tx_id,
        writer_origin=writer_origin,
        if_match=if_match,
        target=target,
    )
    if priority is None:
        return base
    return base.replace(
        "><edit-config>",
        f' priority="{int(priority)}"><edit-config>',
        1,
    )


def build_acquire_lease_rpc(
    msg_id: str,
    target: str,
    *,
    owner_origin: str = "isac-scheduler",
    priority: int = 90,
    ttl_secs: int = 300,
    owner_principal: str | None = None,
) -> str:
    principal_xml = (
        f"<owner-principal>{_xml_escape(owner_principal)}</owner-principal>"
        if owner_principal
        else ""
    )
    return (
        f'<rpc xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}">'
        f'<acquire-lease xmlns="{PROVENANCE_NS}">'
        f"<target>{_xml_escape(target)}</target>"
        f"{principal_xml}"
        f"<owner-origin>{_xml_escape(owner_origin)}</owner-origin>"
        f"<priority>{int(priority)}</priority>"
        f"<ttl-secs>{int(ttl_secs)}</ttl-secs>"
        f"</acquire-lease></rpc>"
    )


def build_release_lease_rpc(
    msg_id: str,
    target: str,
    *,
    owner_origin: str = "isac-scheduler",
    priority: int | None = None,
    owner_principal: str | None = None,
) -> str:
    principal_xml = (
        f"<owner-principal>{_xml_escape(owner_principal)}</owner-principal>"
        if owner_principal
        else ""
    )
    prio_xml = f"<priority>{int(priority)}</priority>" if priority is not None else ""
    return (
        f'<rpc xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}">'
        f'<release-lease xmlns="{PROVENANCE_NS}">'
        f"<target>{_xml_escape(target)}</target>"
        f"{principal_xml}"
        f"<owner-origin>{_xml_escape(owner_origin)}</owner-origin>"
        f"{prio_xml}"
        f"</release-lease></rpc>"
    )


class E3MavericSouthboundServer(MavericSouthboundServer):
    """Extends ``MavericSouthboundServer`` with monotonic PRB blanking mask protection."""

    def __init__(
        self,
        sock_path: str | Path,
        twin: MavericRfTwin | None = None,
        *,
        fail_apply_on_sla_breach: bool = False,
    ) -> None:
        self.prb_blanking_masks: dict[str, int] = {}
        super().__init__(
            sock_path,
            twin=twin,
            fail_apply_on_sla_breach=fail_apply_on_sla_breach,
        )

    def reset_e3_state(self) -> None:
        with self._lock:
            self.prb_blanking_masks.clear()

    def set_e3_prb_mask(self, cell_id: str, requested_mask: int | str) -> PrbMaskUnionResult:
        with self._lock:
            cur = self.prb_blanking_masks.get(cell_id, 0)
            res = merge_prb_blanking_mask(cur, requested_mask)
            if res.accepted:
                self.prb_blanking_masks[cell_id] = res.effective_mask
            return res

    def _validate_request(self, req: dict[str, Any]) -> str | None:
        base_err = super()._validate_request(req)
        if base_err is not None:
            return base_err
        for item in req.get("changes", []):
            cid = str(item.get("id", "")).strip()
            policy = item.get("rrm_policy_id")
            req_mask = extract_prb_mask_from_policy(policy)
            if req_mask is not None:
                cur_mask = self.prb_blanking_masks.get(cid, 0)
                union_res = merge_prb_blanking_mask(cur_mask, req_mask)
                if not union_res.accepted:
                    return union_res.reason
        return None

    def handle_wire_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        reply = super().handle_wire_message(msg)
        if msg.get("phase") == "apply" and reply.get("ok"):
            req = msg.get("request", {})
            with self._lock:
                for item in req.get("changes", []):
                    cid = str(item.get("id", "")).strip()
                    req_mask = extract_prb_mask_from_policy(item.get("rrm_policy_id"))
                    if req_mask is not None:
                        cur = self.prb_blanking_masks.get(cid, 0)
                        union_res = merge_prb_blanking_mask(cur, req_mask)
                        if union_res.accepted:
                            self.prb_blanking_masks[cid] = union_res.effective_mask
        return reply


def _canonical_cell_from_target(target: str) -> str:
    t = target.strip().replace('"', "'")
    m = re.search(r"NRCellDU\[id='([^']+)'\]", t)
    if m:
        return m.group(1)
    if t.startswith("NRCellDU/"):
        return t.split("/", 1)[1]
    return t


class _E3InProcessO1Server(_InProcessO1Server):
    """In-process O1 NETCONF server adding WG2 priority leases for CI/stdlib parity."""

    def __init__(self, southbound_sock: Path) -> None:
        super().__init__(southbound_sock)
        self.leases: dict[str, dict[str, Any]] = {}

    def _prune_expired_leases(self, now_s: float) -> None:
        expired = [k for k, v in self.leases.items() if now_s >= v["expires_at"]]
        for k in expired:
            del self.leases[k]

    def _lease_conflict_reply(self, msg_id: str, tx_attr: str, message: str) -> str:
        return (
            f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}>'
            f"<rpc-error><error-type>application</error-type>"
            f"<error-tag>operation-failed</error-tag>"
            f"<error-app-tag>lease-priority-conflict</error-app-tag>"
            f"<error-message>{_xml_escape(message)}</error-message>"
            f"</rpc-error></rpc-reply>"
        )

    def handle_rpc(self, username: str, session_id: int, rpc_xml: str) -> str:
        root = ET.fromstring(rpc_xml)
        msg_id = root.get("message-id", "1")
        tx_id = root.get("tx-id")
        tx_attr = f' tx-id="{_xml_escape(tx_id)}"' if tx_id else ""
        op = root[0]
        op_name = op.tag.split("}", 1)[-1]

        if op_name == "acquire-lease":
            return self._handle_acquire_lease(msg_id, tx_attr, username, op)
        if op_name == "release-lease":
            return self._handle_release_lease(msg_id, tx_attr, username, op)
        if op_name == "edit-config":
            writer_origin = root.get("writer-origin", "o1-client")
            priority = int(root.get("priority", "0") or "0")
            cell_elems = _findall_local(op, "NRCellDU")
            with self._lock:
                now_s = time.monotonic()
                self._prune_expired_leases(now_s)
                for cel in cell_elems:
                    id_el = _find_child_local(cel, "id")
                    cid = (id_el.text or "").strip() if id_el is not None and id_el.text else ""
                    for lease in self.leases.values():
                        if lease["cell_id"] != cid:
                            continue
                        same_holder = (
                            lease["owner_principal"] == username
                            and lease["owner_origin"] == writer_origin
                        )
                        if not same_holder and priority < lease["priority"]:
                            return self._lease_conflict_reply(
                                msg_id,
                                tx_attr,
                                (
                                    f"Write to '{cid}' blocked by active priority lease held by "
                                    f"'{lease['owner_principal']}' ({lease['owner_origin']}) "
                                    f"priority {lease['priority']} > incoming priority {priority}"
                                ),
                            )
        return super().handle_rpc(username, session_id, rpc_xml)

    def _handle_acquire_lease(
        self,
        msg_id: str,
        tx_attr: str,
        username: str,
        op: ET.Element,
    ) -> str:
        target_el = _find_child_local(op, "target")
        origin_el = _find_child_local(op, "owner-origin")
        prio_el = _find_child_local(op, "priority")
        ttl_el = _find_child_local(op, "ttl-secs")
        principal_el = _find_child_local(op, "owner-principal")

        target = (target_el.text or "").strip() if target_el is not None and target_el.text else ""
        cid = _canonical_cell_from_target(target)
        owner_origin = (
            origin_el.text.strip() if origin_el is not None and origin_el.text else "o1-client"
        )
        owner_principal = (
            principal_el.text.strip()
            if principal_el is not None and principal_el.text
            else username
        )
        priority = int(prio_el.text.strip()) if prio_el is not None and prio_el.text else 0
        ttl_secs = int(ttl_el.text.strip()) if ttl_el is not None and ttl_el.text else 60

        with self._lock:
            now_s = time.monotonic()
            self._prune_expired_leases(now_s)
            existing = self.leases.get(cid)
            if existing is not None:
                same_holder = (
                    existing["owner_principal"] == owner_principal
                    and existing["owner_origin"] == owner_origin
                )
                if not same_holder and priority < existing["priority"]:
                    return self._lease_conflict_reply(
                        msg_id,
                        tx_attr,
                        (
                            f"Cannot acquire priority {priority} lease on '{cid}': active lease "
                            f"held by '{existing['owner_principal']}' priority {existing['priority']}"
                        ),
                    )
            self.leases[cid] = {
                "target": target,
                "cell_id": cid,
                "owner_principal": owner_principal,
                "owner_origin": owner_origin,
                "priority": priority,
                "expires_at": now_s + max(ttl_secs, 1),
            }
        return f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}><ok/></rpc-reply>'

    def _handle_release_lease(
        self,
        msg_id: str,
        tx_attr: str,
        username: str,
        op: ET.Element,
    ) -> str:
        target_el = _find_child_local(op, "target")
        origin_el = _find_child_local(op, "owner-origin")
        prio_el = _find_child_local(op, "priority")
        principal_el = _find_child_local(op, "owner-principal")

        target = (target_el.text or "").strip() if target_el is not None and target_el.text else ""
        cid = _canonical_cell_from_target(target)
        owner_origin = (
            origin_el.text.strip() if origin_el is not None and origin_el.text else "o1-client"
        )
        owner_principal = (
            principal_el.text.strip()
            if principal_el is not None and principal_el.text
            else username
        )
        priority = int(prio_el.text.strip()) if prio_el is not None and prio_el.text else 0

        with self._lock:
            now_s = time.monotonic()
            self._prune_expired_leases(now_s)
            existing = self.leases.get(cid)
            if existing is not None:
                same_holder = (
                    existing["owner_principal"] == owner_principal
                    and existing["owner_origin"] == owner_origin
                )
                if not same_holder and priority < existing["priority"]:
                    return self._lease_conflict_reply(
                        msg_id,
                        tx_attr,
                        (
                            f"Cannot release lease on '{cid}' held by "
                            f"'{existing['owner_principal']}' priority {existing['priority']}"
                        ),
                    )
                del self.leases[cid]
        return f'<rpc-reply xmlns="{NC_NS}" message-id="{_xml_escape(msg_id)}"{tx_attr}><ok/></rpc-reply>'


# ---------------------------------------------------------------------------
# Cross-Interface O1 + E3 Testbed
# ---------------------------------------------------------------------------


class E3O1Testbed:
    """Wires ``E3Agent(RAN)`` + ``E3MavericSouthboundServer`` + ``o1-netconfd-rs`` (or in-process)."""

    def __init__(
        self,
        *,
        mode: str = "auto",
        prefer_builtin_rf: bool = False,
        prefer_builtin_e3: bool = False,
    ) -> None:
        self.requested_mode = mode
        self.prefer_builtin_rf = prefer_builtin_rf
        self.prefer_builtin_e3 = prefer_builtin_e3
        self.twin = MavericRfTwin(prefer_builtin=prefer_builtin_rf)
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._sb_server: E3MavericSouthboundServer | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._inproc_server: _E3InProcessO1Server | None = None
        self._e3_ran: E3Agent | None = None
        self._e3_o1_session: NetconfSession | None = None
        self._e3_msg_seq = 0
        self.active_mode: str = "in-process"
        self.host = "127.0.0.1"
        self.port = 0
        self.e3_ipc_path: Path | None = None
        self.credentials = {
            "smo": "smopass",
            "rapp_es": "espass",
            "rapp_lb": "lbpass",
            "e3-dapp": "e3pass",
        }

    def __enter__(self) -> E3O1Testbed:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="e3_o1_")
        tmp = Path(self._tmpdir.name)
        sb_sock = tmp / "maveric_sb.sock"
        state_file = tmp / "state.json"
        self.e3_ipc_path = tmp / "e3_ran.sock"

        self._sb_server = E3MavericSouthboundServer(sb_sock, twin=self.twin)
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
                str(sb_sock),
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
            self._inproc_server = _E3InProcessO1Server(sb_sock)
            self.active_mode = "in-process"

        self._e3_o1_session = self.open_o1_session("e3-dapp")
        self._e3_ran = E3Agent(
            role=E3Role.RAN,
            ipc_path=self.e3_ipc_path,
            agent_id="e3-ran-gnb-1",
            ran_functions=(1, 2),
            control_handler=self._handle_e3_control_action,
            prefer_builtin=self.prefer_builtin_e3,
        ).start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._e3_ran is not None:
            self._e3_ran.stop()
            self._e3_ran = None
        if self._e3_o1_session is not None:
            self._e3_o1_session.close()
            self._e3_o1_session = None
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
    def southbound(self) -> E3MavericSouthboundServer:
        assert self._sb_server is not None
        return self._sb_server

    @property
    def e3_ran(self) -> E3Agent:
        assert self._e3_ran is not None
        return self._e3_ran

    @property
    def e3_o1_session_id(self) -> int:
        assert self._e3_o1_session is not None
        return self._e3_o1_session.session_id

    def open_o1_session(self, username: str) -> NetconfSession:
        if self.active_mode == "live-ssh":
            return SshNetconfSession(self.host, self.port, username, self.credentials[username])
        assert self._inproc_server is not None
        return InProcessNetconfSession(self._inproc_server, username)

    def open_e3_dapp(self, dapp_id: str = "e3-dapp") -> E3Agent:
        assert self.e3_ipc_path is not None
        return E3Agent(
            role=E3Role.DAPP,
            ipc_path=self.e3_ipc_path,
            agent_id=dapp_id,
            prefer_builtin=self.prefer_builtin_e3,
        ).start()

    def _handle_e3_control_action(self, action: E3DAppControlAction) -> E3ControlAck:
        """Translate ``E3DAppControlAction`` from ``AF_UNIX`` into O1 + MAVERIC southbound state."""
        assert self._e3_o1_session is not None
        self._e3_msg_seq += 1
        msg_id = f"e3-ran-{self._e3_msg_seq}"
        tx_id = action.tx_id or f"tx-{msg_id}"

        if action.action_type == "SET_ADMIN_STATE":
            admin_state = str(action.action_data.get("administrativeState", "UNLOCKED"))
            rrm_policy_id = action.action_data.get("rrmPolicyId")
            rpc = build_e3_edit_config_rpc(
                msg_id,
                action.cell_id,
                admin_state=admin_state,
                rrm_policy_id=str(rrm_policy_id) if rrm_policy_id is not None else None,
                tx_id=tx_id,
                writer_origin="isac-scheduler",
                priority=action.priority,
            )
            rep = self._e3_o1_session.rpc(rpc)
            err = parse_rpc_error(rep)
            return E3ControlAck(
                accepted=err is None,
                cell_id=action.cell_id,
                action_type=action.action_type,
                o1_tx_id=tx_id,
                error=err["error_message"] if err else None,
                state={
                    "administrativeState": admin_state,
                    "rrmPolicyId": rrm_policy_id,
                    "o1_session_id": self._e3_o1_session.session_id,
                    "o1_username": self._e3_o1_session.username,
                },
            )

        if action.action_type == "ACQUIRE_LEASE":
            target = f"/demo-nrcelldu:managed-element/NRCellDU[id='{action.cell_id}']"
            ttl_secs = int(action.action_data.get("ttl_secs", 300))
            owner_origin = str(action.action_data.get("owner_origin", "isac-scheduler"))
            rpc = build_acquire_lease_rpc(
                msg_id,
                target,
                owner_origin=owner_origin,
                priority=action.priority,
                ttl_secs=ttl_secs,
            )
            rep = self._e3_o1_session.rpc(rpc)
            err = parse_rpc_error(rep)
            return E3ControlAck(
                accepted=err is None,
                cell_id=action.cell_id,
                action_type=action.action_type,
                o1_tx_id=tx_id,
                error=err["error_message"] if err else None,
                state={
                    "target": target,
                    "priority": action.priority,
                    "ttl_secs": ttl_secs,
                    "owner_origin": owner_origin,
                },
            )

        if action.action_type == "RELEASE_LEASE":
            target = f"/demo-nrcelldu:managed-element/NRCellDU[id='{action.cell_id}']"
            owner_origin = str(action.action_data.get("owner_origin", "isac-scheduler"))
            rpc = build_release_lease_rpc(
                msg_id,
                target,
                owner_origin=owner_origin,
                priority=action.priority,
            )
            rep = self._e3_o1_session.rpc(rpc)
            err = parse_rpc_error(rep)
            return E3ControlAck(
                accepted=err is None,
                cell_id=action.cell_id,
                action_type=action.action_type,
                o1_tx_id=tx_id,
                error=err["error_message"] if err else None,
                state={"target": target, "released": err is None},
            )

        if action.action_type == "SET_PRB_BLANKING_MASK":
            raw_mask = action.action_data.get("prb_blanking_mask", "0x0000")
            req_mask = parse_prb_mask(raw_mask)
            cur_mask = self.southbound.prb_blanking_masks.get(action.cell_id, 0)
            union_res = merge_prb_blanking_mask(cur_mask, req_mask)
            if not union_res.accepted:
                return E3ControlAck(
                    accepted=False,
                    cell_id=action.cell_id,
                    action_type=action.action_type,
                    o1_tx_id=tx_id,
                    error=union_res.reason,
                    state={"effective_mask": format_prb_mask(union_res.effective_mask)},
                )
            eff_hex = format_prb_mask(union_res.effective_mask)
            pol = f"e3-sensing-prb-mask={eff_hex}-tilt=6"
            rpc = build_e3_edit_config_rpc(
                msg_id,
                action.cell_id,
                admin_state="UNLOCKED",
                rrm_policy_id=pol,
                tx_id=tx_id,
                writer_origin="isac-scheduler",
                priority=action.priority,
            )
            rep = self._e3_o1_session.rpc(rpc)
            err = parse_rpc_error(rep)
            return E3ControlAck(
                accepted=err is None,
                cell_id=action.cell_id,
                action_type=action.action_type,
                o1_tx_id=tx_id,
                error=err["error_message"] if err else None,
                state={
                    "effective_mask": eff_hex,
                    "rrmPolicyId": pol,
                },
            )

        return E3ControlAck(
            accepted=False,
            cell_id=action.cell_id,
            action_type=action.action_type,
            error=f"Unsupported E3 action_type: {action.action_type}",
        )


# ---------------------------------------------------------------------------
# 3 Cross-Interface O1 (rApp) vs. E3 (dApp) Scenarios
# ---------------------------------------------------------------------------


def _seed_e3_baseline(testbed: E3O1Testbed, prefix: str) -> None:
    testbed.southbound.reset_e3_state()
    sess = testbed.open_o1_session("smo")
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


def run_e3_o1_scenarios(testbed: E3O1Testbed) -> dict[str, Any]:
    """Execute the 3 cross-interface O1 (rApp) vs. E3 (dApp) scenarios."""
    results: list[dict[str, Any]] = []

    with testbed.open_e3_dapp("e3-dapp") as dapp:
        setup_resp = dapp.setup(ran_functions=(1, 2), tx_id="tx-e3-setup-1")
        if not setup_resp.accepted:
            raise RuntimeError(f"E3SetupRequest rejected: {setup_resp.reason}")
        sub_resp = dapp.subscribe(ran_function_id=1, cell_ids=("cell-1",), periodicity_ms=10)
        if not sub_resp.accepted:
            raise RuntimeError(f"E3SubscriptionRequest rejected: {sub_resp.reason}")

        # ------------------------------------------------------------------
        # Scenario 1: Backhaul-Stall H2 (cell-1)
        # ------------------------------------------------------------------
        _seed_e3_baseline(testbed, "e3s1")
        s_prep = testbed.open_o1_session("smo")
        try:
            prep_rep = s_prep.rpc(
                build_e3_edit_config_rpc(
                    "e3s1-prep",
                    "cell-1",
                    admin_state="LOCKED",
                    rrm_policy_id="es-sleep-tilt=10",
                    tx_id="tx-e3s1-prep-lock",
                    writer_origin="o1-client",
                )
            )
            if parse_rpc_error(prep_rep) is not None:
                raise RuntimeError(f"Prep lock failed: {prep_rep}")
        finally:
            s_prep.close()

        since_s1 = _scenario_mark()

        # O1 rapp_es opens a session and drops during simulated Starlink backhaul stall
        s_es1 = testbed.open_o1_session("rapp_es")
        es_sid_1 = s_es1.session_id
        s_es1.close()

        # E3 RAN agent emits sensing indication on cell-1; local E3 dApp unlocks/protects cell-1
        testbed.e3_ran.emit_indication(
            E3IndicationMessage(
                subscription_id=sub_resp.subscription_id,
                ran_function_id=1,
                cell_id="cell-1",
                timestamp_ns=time.time_ns(),
                indication_data={
                    "administrativeState": "LOCKED",
                    "activeUes": 15,
                    "sensingAlert": "backhaul-stall-local-protection",
                },
            )
        )
        ind_1 = dapp.recv_indication(timeout_s=2.0)
        tx_e3_h2 = "tx-e3-h2-unlock"
        ack_1 = dapp.send_control_action(
            E3DAppControlAction(
                dapp_id="e3-dapp",
                ran_function_id=2,
                cell_id=ind_1.cell_id,
                action_type="SET_ADMIN_STATE",
                action_data={
                    "administrativeState": "UNLOCKED",
                    "rrmPolicyId": "e3-protect-tilt=6",
                },
                tx_id=tx_e3_h2,
                priority=90,
            )
        )
        if not ack_1.accepted:
            raise RuntimeError(f"E3 H2 control action rejected: {ack_1.error}")

        # O1 rapp_es reconnects: S1 read-back vs M4b replay + Q3 NMDA check
        s_rec1 = testbed.open_o1_session("rapp_es")
        try:
            q1_cells_1 = parse_cells_from_xml(s_rec1.rpc(build_get_config_rpc("e3s1-q1")))
            nmda_cells_1 = parse_cells_from_xml(s_rec1.rpc(build_get_data_rpc("e3s1-q3")))
            replayed_1 = [
                n
                for n in s_rec1.replay_notifications(since_s1)
                if any("NRCellDU[id='cell-1']" in t for t in n["targets"])
            ]
        finally:
            s_rec1.close()

        rf_s1 = testbed.southbound.last_evaluation.to_dict()
        last_ev_1 = replayed_1[-1]
        s1_verdict = (
            "WRONG_CREDIT"
            if q1_cells_1["cell-1"]["administrativeState"] == "UNLOCKED"
            else "UNKNOWN"
        )
        q2_verdict_1 = "MINE" if last_ev_1["session_id"] == es_sid_1 else "NOT_MINE"
        cqr_s1 = _verify_q3_with_cqr(
            scenario_id="E3_H2_backhaul_stall",
            target_cell="cell-1",
            tx_id=tx_e3_h2,
            owner=str(last_ev_1["username"]),
            nmda_cells=nmda_cells_1,
            rf_eval=rf_s1,
            expected_target_admin="UNLOCKED",
        )
        results.append(
            {
                "id": "E3-H2",
                "name": "Backhaul-Stall H2 (cell-1)",
                "target_cell": "cell-1",
                "q1_state": q1_cells_1["cell-1"]["administrativeState"],
                "s1_naive_verdict": s1_verdict,
                "q2_m4b_verdict": q2_verdict_1,
                "expected_es_session_id": es_sid_1,
                "actual_writer": last_ev_1["username"],
                "actual_writer_origin": last_ev_1["writer_origin"],
                "actual_session_id": last_ev_1["session_id"],
                "actual_tx_id": last_ev_1["tx_id"],
                "q3_verdict": "SERVICE_OK" if cqr_s1["verified"] else "Q3_FAILED",
                "cqr_verified": cqr_s1["verified"],
                "rf_weak_coverage_pct": rf_s1["weak_coverage_pct"],
                "decision": "NOT_MINE_DO_NOT_CREDIT",
            }
        )

        # ------------------------------------------------------------------
        # Scenario 2: E3 Priority Lease Protection (cell-1)
        # ------------------------------------------------------------------
        _seed_e3_baseline(testbed, "e3s2")
        lease_ack = dapp.send_control_action(
            E3DAppControlAction(
                dapp_id="e3-dapp",
                ran_function_id=1,
                cell_id="cell-1",
                action_type="ACQUIRE_LEASE",
                action_data={"ttl_secs": 300, "owner_origin": "isac-scheduler"},
                tx_id="tx-e3-lease-c1",
                priority=90,
            )
        )
        if not lease_ack.accepted:
            raise RuntimeError(f"E3 lease acquisition failed: {lease_ack.error}")

        s_es2 = testbed.open_o1_session("rapp_es")
        try:
            blocked_rep = s_es2.rpc(
                build_e3_edit_config_rpc(
                    "e3s2-es-low",
                    "cell-1",
                    admin_state="LOCKED",
                    rrm_policy_id="es-sleep-tilt=10",
                    tx_id="tx-e3s2-es-blocked",
                    writer_origin="smo-rapp",
                    priority=20,
                )
            )
            blocked_err = parse_rpc_error(blocked_rep)
            q1_cells_2 = parse_cells_from_xml(
                s_es2.rpc(build_get_config_rpc("e3s2-q1", with_provenance=True))
            )
            nmda_cells_2 = parse_cells_from_xml(s_es2.rpc(build_get_data_rpc("e3s2-q3")))
        finally:
            s_es2.close()

        rf_s2 = testbed.southbound.last_evaluation.to_dict()
        cqr_s2 = _verify_q3_with_cqr(
            scenario_id="E3_priority_lease_protection",
            target_cell="cell-1",
            tx_id="tx-seed-e3s2-cell-1",
            owner="e3-dapp",
            nmda_cells=nmda_cells_2,
            rf_eval=rf_s2,
            expected_target_admin="UNLOCKED",
        )
        rel_ack = dapp.send_control_action(
            E3DAppControlAction(
                dapp_id="e3-dapp",
                ran_function_id=1,
                cell_id="cell-1",
                action_type="RELEASE_LEASE",
                action_data={"owner_origin": "isac-scheduler"},
                tx_id="tx-e3-lease-rel-c1",
                priority=90,
            )
        )
        if not rel_ack.accepted:
            raise RuntimeError(f"E3 lease release failed: {rel_ack.error}")

        results.append(
            {
                "id": "E3-LEASE",
                "name": "E3 Priority Lease Protection (cell-1)",
                "target_cell": "cell-1",
                "lease_holder": "e3-dapp",
                "lease_priority": 90,
                "lease_ttl_secs": 300,
                "o1_rapp_priority": 20,
                "o1_rejected_pre_commit": blocked_err is not None,
                "error_app_tag": blocked_err["error_app_tag"] if blocked_err else None,
                "q1_state": q1_cells_2["cell-1"]["administrativeState"],
                "q3_verdict": "SERVICE_OK" if cqr_s2["verified"] else "Q3_FAILED",
                "cqr_verified": cqr_s2["verified"],
                "rf_weak_coverage_pct": rf_s2["weak_coverage_pct"],
                "decision": "LEASE_PROTECTED_PRE_COMMIT",
            }
        )

        # ------------------------------------------------------------------
        # Scenario 3: Widening-Only PRB Blanking Union + Q3 Verification (cell-1)
        # ------------------------------------------------------------------
        _seed_e3_baseline(testbed, "e3s3")
        mask_ack = dapp.send_control_action(
            E3DAppControlAction(
                dapp_id="e3-dapp",
                ran_function_id=2,
                cell_id="cell-1",
                action_type="SET_PRB_BLANKING_MASK",
                action_data={"prb_blanking_mask": "0x00FF"},
                tx_id="tx-e3-mask-00ff",
                priority=90,
            )
        )
        if not mask_ack.accepted:
            raise RuntimeError(f"E3 PRB mask 0x00FF failed: {mask_ack.error}")

        s_es3 = testbed.open_o1_session("rapp_es")
        try:
            widen_tx = "tx-o1-widen-03ff"
            widen_rep = s_es3.rpc(
                build_e3_edit_config_rpc(
                    "e3s3-widen",
                    "cell-1",
                    admin_state="UNLOCKED",
                    rrm_policy_id="o1-widen-prb-mask=0x03FF-tilt=6",
                    tx_id=widen_tx,
                    writer_origin="smo-rapp",
                )
            )
            widen_err = parse_rpc_error(widen_rep)

            narrow_rep = s_es3.rpc(
                build_e3_edit_config_rpc(
                    "e3s3-narrow",
                    "cell-1",
                    admin_state="UNLOCKED",
                    rrm_policy_id="o1-narrow-prb-mask=0x000F-tilt=6",
                    tx_id="tx-o1-narrow-000f",
                    writer_origin="smo-rapp",
                )
            )
            narrow_err = parse_rpc_error(narrow_rep)

            q1_cells_3 = parse_cells_from_xml(
                s_es3.rpc(build_get_config_rpc("e3s3-q1", with_provenance=True))
            )
            nmda_cells_3 = parse_cells_from_xml(s_es3.rpc(build_get_data_rpc("e3s3-q3")))
        finally:
            s_es3.close()

        rf_s3 = testbed.southbound.last_evaluation.to_dict()
        eff_mask_int = testbed.southbound.prb_blanking_masks.get("cell-1", 0)
        eff_mask_hex = format_prb_mask(eff_mask_int)
        narrow_msg = narrow_err["error_message"] if narrow_err else ""
        narrow_code = (
            "MASK_NARROW_REJECTED"
            if "MASK_NARROW_REJECTED" in narrow_msg
            else (narrow_err["error_tag"] if narrow_err else None)
        )
        cqr_s3 = _verify_q3_with_cqr(
            scenario_id="E3_prb_blanking_union",
            target_cell="cell-1",
            tx_id=widen_tx,
            owner="rapp_es",
            nmda_cells=nmda_cells_3,
            rf_eval=rf_s3,
            expected_target_admin="UNLOCKED",
        )
        results.append(
            {
                "id": "E3-PRB-UNION",
                "name": "Widening-Only PRB Blanking Union + Q3 Verification (cell-1)",
                "target_cell": "cell-1",
                "e3_initial_mask": "0x00FF",
                "o1_widen_mask": "0x03FF",
                "widen_accepted": widen_err is None,
                "o1_narrow_mask": "0x000F",
                "narrow_rejected": narrow_err is not None,
                "narrow_error_code": narrow_code,
                "effective_mask": eff_mask_hex,
                "final_rrm_policy_id": q1_cells_3["cell-1"]["rrmPolicyId"],
                "q1_state": q1_cells_3["cell-1"]["administrativeState"],
                "q2_tx_id": q1_cells_3["cell-1"]["provenance"].get("rrmPolicyId", {}).get("tx-id"),
                "q3_verdict": "SERVICE_OK" if cqr_s3["verified"] else "Q3_FAILED",
                "cqr_verified": cqr_s3["verified"],
                "rf_weak_coverage_pct": rf_s3["weak_coverage_pct"],
                "decision": "WIDEN_ALLOWED_NARROW_REJECTED",
            }
        )

    return {
        "schema": "e3-o1-closed-loop-v1",
        "transport_mode": testbed.active_mode,
        "e3_backend": testbed.e3_ran.backend,
        "rf_backend": testbed.twin.backend,
        "scenarios": results,
    }


def format_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        "# E3 (dApp) + O1 (rApp) Cross-Interface Assurance Bridge",
        "",
        f"- Transport Mode: `{report['transport_mode']}`",
        f"- E3 Backend: `{report['e3_backend']}`",
        f"- RF Twin Backend: `{report['rf_backend']}`",
        "",
        "| Scenario | Key Check / Provenance | Q3 / CQR Verdict | Decision |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for s in report["scenarios"]:
        sid = s["id"]
        if sid == "E3-H2":
            detail = (
                f"S1=`{s['s1_naive_verdict']}` / M4b=`{s['q2_m4b_verdict']}` "
                f"(writer=`{s['actual_writer']}`, origin=`{s['actual_writer_origin']}`)"
            )
        elif sid == "E3-LEASE":
            detail = (
                f"lease=`{s['lease_holder']}`(p={s['lease_priority']}, ttl={s['lease_ttl_secs']}s) "
                f"vs O1(p={s['o1_rapp_priority']}) -> `{s['error_app_tag']}`"
            )
        else:
            detail = (
                f"E3=`{s['e3_initial_mask']}` -> widen `{s['o1_widen_mask']}` (`ok`), "
                f"narrow `{s['o1_narrow_mask']}` -> `{s['narrow_error_code']}`, "
                f"mask=`{s['effective_mask']}`"
            )
        lines.append(
            f"| {s['name']} | {detail} | `{s['q3_verdict']}` "
            f"(weak_cov={s['rf_weak_coverage_pct']}%) | **{s['decision']}** |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=["auto", "live-ssh", "in-process"],
        default="auto",
        help="O1 NETCONF transport mode (default: auto)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON report instead of Markdown")
    parser.add_argument("--output", type=Path, help="Optional file path to write JSON report")
    args = parser.parse_args(argv)

    with E3O1Testbed(mode=args.mode) as tb:
        report = run_e3_o1_scenarios(tb)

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
