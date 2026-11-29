"""Local NETCONF 1.0 XML message experiment over a subprocess pipe."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
CAP = "urn:ietf:params:netconf:base:1.0"
FRAME = b"]]>]]>"
MODEL = (
    ("me", "urn:mgunjan:autonomous-ran-assurance:managed-element", "ManagedElement", "odu-1"),
    ("du", "urn:mgunjan:autonomous-ran-assurance:gnbdufunction", "GNBDUFunction", "du-1"),
    ("cell", "urn:mgunjan:autonomous-ran-assurance:nrcelldu", "NRCellDU", "cell-17"),
)
ET.register_namespace("nc", NC)
for prefix, namespace, _, _ in MODEL:
    ET.register_namespace(prefix, namespace)


def q(namespace, tag):
    return f"{{{namespace}}}{tag}"


def add(parent, tag, text=None, namespace=NC):
    element = ET.SubElement(parent, q(namespace, tag))
    element.text = text
    return element


def cell_tree(parent, state=None):
    for _, namespace, element, identifier in MODEL:
        parent = add(parent, element, namespace=namespace)
        add(parent, "id", identifier, namespace=namespace)
    namespace = MODEL[-1][1]
    add(add(parent, "attributes", namespace=namespace), "administrativeState", state, namespace)


def hello(server=False):
    node = ET.Element(q(NC, "hello"))
    capabilities = add(node, "capabilities")
    add(capabilities, "capability", CAP)
    if server:
        add(capabilities, "capability", "urn:ietf:params:netconf:capability:writable-running:1.0")
        add(node, "session-id", "17")
    return node


def rpc(message_id, operation):
    node = ET.Element(q(NC, "rpc"), {"message-id": message_id})
    body = add(node, operation)
    if operation == "edit-config":
        add(add(body, "target"), "running")
        cell_tree(add(body, "config"), "UNLOCKED")
    else:
        add(add(body, "source"), "running")
        selection = ET.SubElement(body, q(NC, "filter"), {"type": "subtree"})
        cell_tree(selection)
    return node


def frames(nodes):
    return b"".join(ET.tostring(node, encoding="utf-8") + FRAME for node in nodes)


def decode(stream):
    chunks = stream.split(FRAME)
    if chunks.pop():
        raise ValueError("Incomplete NETCONF frame")
    return [ET.fromstring(chunk) for chunk in chunks]


class CellDatastore:
    """One fixture resource and an audit of which edit changed it."""

    def __init__(self):
        self.state = "LOCKED"
        self.edits = []

    def apply(self, request, writer):
        operation = request.find(q(NC, "edit-config"))
        value = operation.findtext(".//" + q(MODEL[-1][1], "administrativeState"))
        if self.state != "LOCKED" or value != "UNLOCKED":
            raise ValueError("Unsupported cell-state transition")
        self.state = value
        self.edits.append({"writer": writer, "message_id": request.get("message-id")})


def server(mode):
    client_hello, edit, read = decode(sys.stdin.buffer.read())
    if (ET.tostring(client_hello) != ET.tostring(hello())
            or ET.tostring(edit) != ET.tostring(rpc("101", "edit-config"))
            or ET.tostring(read) != ET.tostring(rpc("102", "get-config"))):
        raise ValueError("Request outside the fixed experiment fixture")
    # Case controls belong to the test harness. They are absent from RPCs.
    delivered = mode != "alternate"
    datastore = CellDatastore()
    if delivered:
        datastore.apply(edit, "original")
    else:
        # This edit comes from another simulated management session.
        datastore.apply(rpc("201", "edit-config"), "other fixture writer")
    replies = [hello(server=True)]
    if mode == "acknowledged":
        add_reply = ET.Element(q(NC, "rpc-reply"), {"message-id": "101"})
        add(add_reply, "ok")
        replies.append(add_reply)
    read_reply = ET.Element(q(NC, "rpc-reply"), {"message-id": "102"})
    cell_tree(add(read_reply, "data"), datastore.state)
    replies.append(read_reply)
    sys.stdout.buffer.write(frames(replies))
    print(json.dumps({"original_request_delivered_to_datastore": delivered,
                      "edits": datastore.edits, "state": datastore.state}), file=sys.stderr)


def run(mode):
    request = frames([hello(), rpc("101", "edit-config"), rpc("102", "get-config")])
    execution = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--server", mode],
                               input=request, capture_output=True, check=True, timeout=10)
    replies = decode(execution.stdout)
    if replies[0].tag != q(NC, "hello"):
        raise RuntimeError("Expected server hello")
    by_id = {node.get("message-id"): node for node in replies[1:]}
    expected_ids = {"101", "102"} if mode == "acknowledged" else {"102"}
    if set(by_id) != expected_ids or len(by_id) != len(replies) - 1:
        raise RuntimeError(f"Unexpected reply IDs for {mode}")
    if "101" in by_id and by_id["101"].find(q(NC, "ok")) is None:
        raise RuntimeError("Expected an edit acknowledgement")
    state = by_id["102"].findtext(".//" + q(MODEL[-1][1], "administrativeState"))
    if state != "UNLOCKED":
        raise RuntimeError("Unexpected configuration read-back")
    return {
        "case": mode, "edit_result": "acknowledged" if "101" in by_id else "unknown",
        "readback": state, "client_frames": request.decode(),
        "server_frames": execution.stdout.decode(),
        "fixture_ground_truth": json.loads(execution.stderr),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--server", choices=["acknowledged", "lost", "alternate"], help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.server:
        server(args.server)
        return
    if args.output is None:
        parser.error("--output is required")
    rows = [run(mode) for mode in ("acknowledged", "lost", "alternate")]
    lost, alternate = rows[1:]
    if (lost["client_frames"] != alternate["client_frames"]
            or lost["server_frames"] != alternate["server_frames"]
            or lost["fixture_ground_truth"] == alternate["fixture_ground_truth"]):
        raise RuntimeError("The indistinguishability comparison failed")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"transport": "local stdio, NETCONF 1.0 framing",
                                       "client_view_matches": True, "runs": rows}, indent=2) + "\n")
    print("PASS: acknowledged control and two different histories with identical client transcripts")


if __name__ == "__main__":
    main()
