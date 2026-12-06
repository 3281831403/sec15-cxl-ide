"""Public smoke tests for the CXL IDE link exercise."""

from __future__ import annotations

import hashlib

import pytest

from cxlide import (
    STAGES,
    derive_key,
    initial_vector,
    parse_key,
    parse_stream,
    profile,
    replay,
)

SID = "0100"
KEYID = "0a0b0c0d"
EPOCH = "0002"
SEED = hashlib.sha256(b"iv-seed").hexdigest()[:16]
MAT = hashlib.sha256(b"material-256").hexdigest()
MAT128 = hashlib.sha256(b"material-128").hexdigest()[:32]


def stream(mode="agile", stream_id=SID, key_id=KEYID, epoch=EPOCH, seed=SEED):
    return {
        "stream_id": stream_id,
        "mode": mode,
        "key_id": key_id,
        "epoch": epoch,
        "iv_seed": seed,
    }


def expected_iv(counter, stream_id=SID, key_id=KEYID, epoch=EPOCH, seed=SEED):
    material = "|".join(("iv", stream_id, key_id, epoch, seed, "%08x" % counter))
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:16]


def expected_key(mode, material, stream_id=SID, key_id=KEYID, epoch=EPOCH):
    salt = "|".join(("cxl-ide", mode, stream_id, key_id, epoch, material))
    return hashlib.sha256(salt.encode("ascii")).hexdigest()


def test_profile_and_stream_context():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["modes"] == ["standard", "agile"]
    assert prof["window"] == 8
    folded = parse_stream(stream())
    assert folded["stream_id"] == SID and folded["key_id"] == KEYID
    assert folded["mode"] == "agile" and folded["epoch"] == EPOCH
    with pytest.raises(ValueError):
        parse_stream(stream(stream_id="A1B2"))
    with pytest.raises(ValueError):
        parse_stream(stream(mode="legacy"))
    with pytest.raises(ValueError):
        parse_stream(stream(seed="0" * 16))
    with pytest.raises(ValueError):
        parse_stream(dict(stream(), extra="1"))


def test_key_lengths_follow_the_mode():
    assert parse_key(MAT, "agile") == MAT
    assert parse_key(MAT128, "standard") == MAT128
    with pytest.raises(ValueError):
        parse_key(MAT128, "agile")
    with pytest.raises(ValueError):
        parse_key(MAT.upper(), "standard")
    with pytest.raises(ValueError):
        parse_key("ab" * 33, "standard")


def test_initial_vector_vectors():
    assert initial_vector(stream(), 0) == expected_iv(0)
    assert initial_vector(stream(), 1) == expected_iv(1)
    assert initial_vector(stream(), 1) != initial_vector(stream(), 2)
    assert len(initial_vector(stream(), 7)) == 16


def test_key_derivation_vectors():
    assert derive_key(stream(), MAT) == expected_key("agile", MAT)
    assert derive_key(stream(mode="standard"), MAT) == expected_key("standard", MAT)
    assert derive_key(stream(), MAT) != derive_key(stream(stream_id="0200"), MAT)


def test_replay_window_slides():
    moved = replay({"highest": 0, "bits": 127}, 5)
    assert moved["accepted"] is True and moved["highest"] == 5
    assert moved["bits"] == 0xE1
    assert replay({"highest": 5, "bits": 0xE1}, 5)["reason"] == "replay"
    assert replay({"highest": 5, "bits": 0xE1}, 4)["accepted"] is True
    assert replay({"highest": 9, "bits": 1}, 1)["reason"] == "stale"
    with pytest.raises(ValueError):
        replay({"highest": 1}, 2)