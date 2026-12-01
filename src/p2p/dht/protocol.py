from __future__ import annotations

import msgpack

from .contact import Contact
from .record import NodeRecord


def pack(obj) -> bytes:
    return msgpack.packb(obj, use_bin_type=True)


def unpack(data: bytes):
    return msgpack.unpackb(data, raw=False)


def encode_ping_request(sender: Contact) -> bytes:
    return pack({"sender": sender.to_dict()})


def decode_ping_request(payload: bytes) -> Contact:
    return Contact.from_dict(unpack(payload)["sender"])


def encode_ping_response(sender: Contact) -> bytes:
    return pack({"sender": sender.to_dict()})


def decode_ping_response(payload: bytes) -> Contact:
    return Contact.from_dict(unpack(payload)["sender"])


def encode_find_node_request(sender: Contact, target: bytes) -> bytes:
    return pack({"sender": sender.to_dict(), "target": target})


def decode_find_node_request(payload: bytes) -> tuple[Contact, bytes]:
    data = unpack(payload)
    return Contact.from_dict(data["sender"]), data["target"]


def encode_find_node_response(
    sender: Contact, contacts: list[Contact]
) -> bytes:
    return pack({
        "sender": sender.to_dict(),
        "contacts": [c.to_dict() for c in contacts],
    })


def decode_find_node_response(
    payload: bytes,
) -> tuple[Contact, list[Contact]]:
    data = unpack(payload)
    sender = Contact.from_dict(data["sender"])
    contacts = [Contact.from_dict(cd) for cd in data["contacts"]]
    return sender, contacts

# ---- STORE ----

def encode_store_request(sender: Contact, record: NodeRecord) -> bytes:
    return pack({"sender": sender.to_dict(), "record": record.to_dict()})


def decode_store_request(payload: bytes) -> tuple[Contact, NodeRecord]:
    data = unpack(payload)
    return Contact.from_dict(data["sender"]), NodeRecord.from_dict(data["record"])


def encode_store_response(status: str, message: str = "") -> bytes:
    return pack({"status": status, "message": message})


def decode_store_response(payload: bytes) -> dict:
    return unpack(payload)


# ---- FIND_VALUE ----

def encode_find_value_request(sender: Contact, key: bytes) -> bytes:
    return pack({"sender": sender.to_dict(), "key": key})


def decode_find_value_request(payload: bytes) -> tuple[Contact, bytes]:
    data = unpack(payload)
    return Contact.from_dict(data["sender"]), data["key"]


def encode_find_value_response_found(
    sender: Contact, record: NodeRecord,
) -> bytes:
    return pack({
        "sender": sender.to_dict(),
        "found": True,
        "record": record.to_dict(),
    })


def encode_find_value_response_not_found(
    sender: Contact, contacts: list[Contact],
) -> bytes:
    return pack({
        "sender": sender.to_dict(),
        "found": False,
        "contacts": [c.to_dict() for c in contacts],
    })


def decode_find_value_response(payload: bytes) -> dict:
    data = unpack(payload)
    return {
        "sender": Contact.from_dict(data["sender"]),
        "found": bool(data["found"]),
        "record": NodeRecord.from_dict(data["record"]) if data["found"] else None,
        "contacts": [Contact.from_dict(c) for c in data.get("contacts", [])],
    }

# ---- TUNNEL ----

def encode_tunnel_build(
    tunnel_id: bytes, path: list[bytes], current_index: int,
    e2e_initiator_wire: bytes,
) -> bytes:
    return pack({
        "tunnel_id": tunnel_id,
        "path": list(path),
        "current_index": current_index,
        "e2e_initiator_wire": e2e_initiator_wire,
    })


def decode_tunnel_build(payload: bytes):
    d = unpack(payload)
    return d["tunnel_id"], d["path"], d["current_index"], d["e2e_initiator_wire"]


def encode_tunnel_build_ok(tunnel_id: bytes, e2e_receiver_wire: bytes) -> bytes:
    return pack({
        "tunnel_id": tunnel_id,
        "e2e_receiver_wire": e2e_receiver_wire,
    })


def decode_tunnel_build_ok(payload: bytes):
    d = unpack(payload)
    return d["tunnel_id"], d["e2e_receiver_wire"]


def encode_tunnel_build_fail(tunnel_id: bytes, reason: str) -> bytes:
    return pack({"tunnel_id": tunnel_id, "reason": reason})


def decode_tunnel_build_fail(payload: bytes):
    d = unpack(payload)
    return d["tunnel_id"], d["reason"]


def encode_tunnel_data(tunnel_id: bytes, seq: int, e2e_payload: bytes) -> bytes:
    return pack({
        "tunnel_id": tunnel_id,
        "seq": seq,
        "payload": e2e_payload,
    })


def decode_tunnel_data(payload: bytes):
    d = unpack(payload)
    return d["tunnel_id"], d["seq"], d["payload"]


def encode_tunnel_ack(tunnel_id: bytes, seq: int) -> bytes:
    return pack({"tunnel_id": tunnel_id, "seq": seq})


def decode_tunnel_ack(payload: bytes):
    d = unpack(payload)
    return d["tunnel_id"], d["seq"]


def encode_tunnel_close(tunnel_id: bytes) -> bytes:
    return pack({"tunnel_id": tunnel_id})


def decode_tunnel_close(payload: bytes):
    d = unpack(payload)
    return d["tunnel_id"]