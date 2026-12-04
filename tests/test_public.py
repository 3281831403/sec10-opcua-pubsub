"""Public contract tests for OPC UA PubSub framing."""

from __future__ import annotations

import pytest

from opcuapubsub import (
    advance_stream,
    encode_message,
    open_stream,
    parse_dataset,
    parse_message,
    parse_publisher,
    run_stream,
    verify_message,
)

PUBLISHER = {"id": "pub-0001", "group": "line-1", "mode": "sign", "key_id": "0011223344556677"}
DATASET = {
    "name": "press-data",
    "fields": [{"name": "pressure", "type": "int"}, {"name": "status", "type": "text"}],
}
MESSAGE = {
    "publisher": "pub-0001",
    "sequence": 7,
    "payload": "42|running",
    "key_id": "0011223344556677",
    "signature": "a" * 32,
}


def test_publisher_dataset_and_message_grammar() -> None:
    publisher = parse_publisher(PUBLISHER)
    assert publisher == PUBLISHER
    assert parse_publisher(dict(PUBLISHER, id="p" * 24))["id"] == "p" * 24
    assert parse_publisher(dict(PUBLISHER, mode="none"))["mode"] == "none"
    dataset = parse_dataset(DATASET)
    assert [field["name"] for field in dataset["fields"]] == ["pressure", "status"]
    assert parse_message(MESSAGE) == MESSAGE
    for bad_publisher in (
        dict(PUBLISHER, id="p" * 25),
        dict(PUBLISHER, id="pub-0001-"),
        dict(PUBLISHER, group="li"),
        dict(PUBLISHER, mode="encrypt-only"),
        dict(PUBLISHER, mode="Sign"),
        dict(PUBLISHER, key_id="0011"),
        dict(PUBLISHER, key_id="0" * 33),
        dict(PUBLISHER, key_id="00112233445566ZZ"),
        dict(PUBLISHER, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_publisher(bad_publisher)
    for bad_dataset in (
        dict(DATASET, fields=[]),
        dict(DATASET, fields=DATASET["fields"] * 3),
        dict(DATASET, fields=[{"name": "pressure", "type": "int"}, {"name": "pressure", "type": "int"}]),
        dict(DATASET, fields=[{"name": "pressure", "type": "float"}]),
        dict(DATASET, fields=[{"name": "pressure"}]),
        dict(DATASET, name="pd"),
    ):
        with pytest.raises(ValueError):
            parse_dataset(bad_dataset)
    for bad_message in (
        dict(MESSAGE, sequence=-1),
        dict(MESSAGE, sequence=4294967296),
        dict(MESSAGE, sequence=True),
        dict(MESSAGE, payload=""),
        dict(MESSAGE, payload="x" * 257),
        dict(MESSAGE, signature="ab"),
        dict(MESSAGE, signature="Z" * 32),
        dict(MESSAGE, key_id="0011223"),
        dict(MESSAGE, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_message(bad_message)


def test_frame_encoding() -> None:
    publisher = parse_publisher(PUBLISHER)
    dataset = parse_dataset(DATASET)
    message = parse_message(MESSAGE)
    frame = encode_message(publisher, dataset, message)
    assert frame == {
        "header": "line-1|0011223344556677|7",
        "body": "pressure=42;status=running",
        "size": len("line-1|0011223344556677|7") + len("pressure=42;status=running"),
    }
    single = parse_dataset({"name": "press-data", "fields": [{"name": "pressure", "type": "int"}]})
    one = parse_message(dict(MESSAGE, payload="42"))
    assert encode_message(publisher, single, one)["body"] == "pressure=42"
    with pytest.raises(ValueError):
        encode_message(publisher, dataset, parse_message(dict(MESSAGE, payload="42")))
    with pytest.raises(ValueError):
        encode_message(publisher, dataset, parse_message(dict(MESSAGE, publisher="pub-0002")))


def test_key_and_signature_verification() -> None:
    publisher = parse_publisher(PUBLISHER)
    message = parse_message(MESSAGE)
    assert verify_message(publisher, message) == {"ok": True, "reasons": [], "sequence": 7}
    wrong_key = parse_message(dict(MESSAGE, key_id="8899aabbccddeeff"))
    assert verify_message(publisher, wrong_key)["reasons"] == ["key"]
    unsigned = parse_message(dict(MESSAGE, signature=""))
    assert verify_message(publisher, unsigned)["reasons"] == ["signature"]
    plain = parse_publisher(dict(PUBLISHER, mode="none"))
    assert verify_message(plain, parse_message(dict(MESSAGE, signature="")))["ok"] is True
    assert verify_message(plain, message)["reasons"] == ["signature"]
    encrypted = parse_publisher(dict(PUBLISHER, mode="sign-and-encrypt"))
    assert verify_message(encrypted, unsigned)["reasons"] == ["signature"]
    both = parse_message(dict(MESSAGE, key_id="8899aabbccddeeff", signature=""))
    assert verify_message(publisher, both)["reasons"] == ["key", "signature"]


def test_sequence_monotonicity() -> None:
    publisher = parse_publisher(PUBLISHER)
    message = parse_message(MESSAGE)
    assert verify_message(publisher, message, 6)["ok"] is True
    assert verify_message(publisher, message, 7)["reasons"] == ["sequence"]
    assert verify_message(publisher, message, 8)["reasons"] == ["sequence"]
    stale = parse_message(dict(MESSAGE, sequence=3))
    assert verify_message(publisher, stale, 7)["reasons"] == ["sequence"]
    combined = parse_message(dict(MESSAGE, sequence=3, key_id="8899aabbccddeeff"))
    assert verify_message(publisher, combined, 7)["reasons"] == ["key", "sequence"]


def test_stream_stages_and_report() -> None:
    session = open_stream(PUBLISHER, DATASET, MESSAGE)
    assert session["stage"] == "configured"
    with pytest.raises(ValueError):
        advance_stream(session, "verified")
    encoded = advance_stream(session, "encoded")
    assert encoded["frame"]["body"] == "pressure=42;status=running"
    with pytest.raises(ValueError):
        advance_stream(encoded, "encoded")
    verified = advance_stream(encoded, "verified")
    assert verified["verdict"]["ok"] is True
    delivered = advance_stream(verified, "delivered")
    assert delivered["last_sequence"] == 7
    reported = advance_stream(delivered, "reported")
    assert reported["report"] == {
        "publisher": "pub-0001",
        "group": "line-1",
        "sequence": 7,
        "size": len("line-1|0011223344556677|7") + len("pressure=42;status=running"),
        "delivered": True,
        "audit": [
            {"seq": 0, "event": "encoded"},
            {"seq": 1, "event": "verified"},
            {"seq": 2, "event": "delivered"},
            {"seq": 3, "event": "reported"},
        ],
    }
    assert run_stream(PUBLISHER, DATASET, MESSAGE) == reported["report"]
    with pytest.raises(ValueError):
        run_stream(PUBLISHER, DATASET, MESSAGE, last_sequence=7)
    with pytest.raises(ValueError):
        advance_stream(reported, "reported")
    assert session["stage"] == "configured"