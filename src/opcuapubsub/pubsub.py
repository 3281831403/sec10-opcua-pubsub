"""OPC UA PubSub: publishers, datasets, frame encoding, key and signature
checks, sequence monotonicity and the staged delivery.

A stream walks ``configured -> encoded -> verified -> delivered -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("configured", "encoded", "verified", "delivered", "reported")
MODES = ("none", "sign", "sign-and-encrypt")
TYPES = ("int", "text", "bool")
MAX_FIELDS = 4
MAX_PAYLOAD = 256
MAX_SEQUENCE = 4294967295

_LOWER = set(string.ascii_lowercase)
_SLUG = _LOWER | set(string.digits) | {"-"}
_HEX = set(string.digits) | set("abcdef")


def _slug(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if any(char not in _SLUG for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def _integer(value, minimum, maximum, what):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % what)
    if not minimum <= value <= maximum:
        raise ValueError("%s must be %d to %d" % (what, minimum, maximum))
    return value


def _hex_text(value, minimum, maximum, what):
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if any(char not in _HEX for char in value):
        raise ValueError("%s must be lowercase hexadecimal" % what)
    return value


def parse_publisher(raw):
    """Validate one publisher with its group, mode and key id."""
    if not isinstance(raw, dict):
        raise ValueError("publishers are mappings")
    if set(raw) - {"id", "group", "mode", "key_id"}:
        raise ValueError("publisher has unknown fields")
    publisher_id = _slug(raw.get("id"), 4, 24, "publisher id")
    group = _slug(raw.get("group"), 3, 16, "writer group")
    mode = raw.get("mode")
    if mode not in MODES:
        raise ValueError("security mode is not supported")
    key_id = _hex_text(raw.get("key_id"), 8, 32, "key id")
    return {"id": publisher_id, "group": group, "mode": mode, "key_id": key_id}


def parse_dataset(raw):
    """Validate one dataset with its field list."""
    if not isinstance(raw, dict):
        raise ValueError("datasets are mappings")
    if set(raw) - {"name", "fields"}:
        raise ValueError("dataset has unknown fields")
    name = _slug(raw.get("name"), 3, 16, "dataset name")
    raw_fields = raw.get("fields")
    if not isinstance(raw_fields, (list, tuple)) or not 1 <= len(raw_fields) <= MAX_FIELDS:
        raise ValueError("datasets carry one to four fields")
    fields = []
    names = []
    for item in raw_fields:
        if not isinstance(item, dict) or set(item) != {"name", "type"}:
            raise ValueError("fields carry a name and a type")
        field_name = _slug(item.get("name"), 3, 16, "field name")
        field_type = item.get("type")
        if field_type not in TYPES:
            raise ValueError("field type is not supported")
        if field_name in names:
            raise ValueError("field names must be unique within a dataset")
        names.append(field_name)
        fields.append({"name": field_name, "type": field_type})
    return {"name": name, "fields": fields}


def parse_message(raw):
    """Validate one pubsub message."""
    if not isinstance(raw, dict):
        raise ValueError("messages are mappings")
    if set(raw) - {"publisher", "sequence", "payload", "key_id", "signature"}:
        raise ValueError("message has unknown fields")
    publisher = _slug(raw.get("publisher"), 4, 24, "publisher id")
    sequence = _integer(raw.get("sequence"), 0, MAX_SEQUENCE, "sequence number")
    payload = raw.get("payload")
    if not isinstance(payload, str) or not 1 <= len(payload) <= MAX_PAYLOAD:
        raise ValueError("payloads carry one to two hundred fifty six characters")
    key_id = _hex_text(raw.get("key_id"), 8, 32, "key id")
    signature = raw.get("signature")
    if not isinstance(signature, str):
        raise ValueError("signatures are strings")
    if signature:
        _hex_text(signature, 16, 64, "signature")
    return {
        "publisher": publisher,
        "sequence": sequence,
        "payload": payload,
        "key_id": key_id,
        "signature": signature,
    }


def encode_message(publisher, dataset, message):
    """Build the deterministic frame for one message."""
    if not isinstance(publisher, dict) or "key_id" not in publisher:
        raise ValueError("publishers must be parsed before encoding")
    if not isinstance(dataset, dict) or "fields" not in dataset:
        raise ValueError("datasets must be parsed before encoding")
    if not isinstance(message, dict) or "sequence" not in message:
        raise ValueError("messages must be parsed before encoding")
    if message["publisher"] != publisher["id"]:
        raise ValueError("messages must come from their publisher")
    parts = message["payload"].split("|")
    if len(parts) != len(dataset["fields"]):
        raise ValueError("payloads carry one segment per dataset field")
    body = ";".join(
        "%s=%s" % (field["name"], part) for field, part in zip(dataset["fields"], parts)
    )
    header = "|".join((publisher["group"], publisher["key_id"], str(message["sequence"])))
    return {"header": header, "body": body, "size": len(header) + len(body)}


def verify_message(publisher, message, last_sequence=None):
    """Collect key, signature and sequence failures in a fixed order."""
    if not isinstance(publisher, dict) or "mode" not in publisher:
        raise ValueError("publishers must be parsed before verification")
    if not isinstance(message, dict) or "signature" not in message:
        raise ValueError("messages must be parsed before verification")
    reasons = []
    if message["key_id"] != publisher["key_id"]:
        reasons.append("key")
    if publisher["mode"] == "none":
        if message["signature"] != "":
            reasons.append("signature")
    elif message["signature"] == "":
        # Both "sign" and "sign-and-encrypt" require a signature.
        reasons.append("signature")
    if last_sequence is not None and message["sequence"] <= last_sequence:
        reasons.append("sequence")
    return {"ok": not reasons, "reasons": reasons, "sequence": message["sequence"]}


def open_stream(publisher, dataset, message):
    """Open a stream in the configured stage."""
    if not isinstance(publisher, dict) or not isinstance(dataset, dict):
        raise ValueError("streams take a publisher and a dataset")
    if not isinstance(message, dict):
        raise ValueError("streams take a message")
    return {
        "stage": "configured",
        "input_publisher": copy.deepcopy(publisher),
        "input_dataset": copy.deepcopy(dataset),
        "input_message": copy.deepcopy(message),
        "publisher": None,
        "dataset": None,
        "message": None,
        "frame": None,
        "verdict": None,
        "last_sequence": None,
        "audit": None,
        "report": None,
    }


def advance_stream(session, stage):
    """Move a stream exactly one stage forward and return the new session."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live stream")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("streams advance exactly one stage at a time")
    state = copy.deepcopy(session)
    if stage == "encoded":
        state["publisher"] = parse_publisher(state["input_publisher"])
        state["dataset"] = parse_dataset(state["input_dataset"])
        state["message"] = parse_message(state["input_message"])
        state["frame"] = encode_message(state["publisher"], state["dataset"], state["message"])
    elif stage == "verified":
        if state["frame"] is None:
            raise ValueError("messages must be encoded before verification")
        state["verdict"] = verify_message(
            state["publisher"], state["message"], state["last_sequence"]
        )
    elif stage == "delivered":
        if state["verdict"] is None:
            raise ValueError("messages must be verified before delivery")
        if not state["verdict"]["ok"]:
            raise ValueError("only verified messages are delivered")
        state["last_sequence"] = state["message"]["sequence"]
    else:
        if state["last_sequence"] is None:
            raise ValueError("messages must be delivered before reporting")
        state["audit"] = [
            {"seq": index, "event": event}
            for index, event in enumerate(("encoded", "verified", "delivered", "reported"))
        ]
        state["report"] = {
            "publisher": state["publisher"]["id"],
            "group": state["publisher"]["group"],
            "sequence": state["message"]["sequence"],
            "size": state["frame"]["size"],
            "delivered": True,
            "audit": list(state["audit"]),
        }
    state["stage"] = stage
    return state


def run_stream(publisher, dataset, message, last_sequence=None):
    """Encode, verify, deliver and report one message in a single call."""
    session = open_stream(publisher, dataset, message)
    session["last_sequence"] = last_sequence
    for stage in ("encoded", "verified", "delivered", "reported"):
        session = advance_stream(session, stage)
    return dict(session["report"])