"""CXL IDE link encryption: stream binding, key ladder, IV and replay window."""

from __future__ import annotations

import hashlib

__all__ = (
    "MODES",
    "POLICIES",
    "STAGES",
    "derive_key",
    "initial_vector",
    "parse_key",
    "parse_stream",
    "profile",
    "replay",
    "run_link",
)

ERROR = "invalid cxl ide link"
STAGES = ("stream", "key", "iv", "window", "activate")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MODES = ("standard", "agile")
HEX = frozenset("0123456789abcdef")
LENGTHS = {"standard": (32, 64), "agile": (64,)}
WINDOW = 8
MAX_SEQUENCE = 0xFFFFFFFF
STREAM_FIELDS = frozenset({"stream_id", "mode", "key_id", "epoch", "iv_seed"})
WINDOW_FIELDS = frozenset({"highest", "bits"})
REQUEST_FIELDS = frozenset(
    {"stream", "material", "counter", "sequence", "iv", "window"}
)


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _hex_any(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _count(value, limit):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the link budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "modes": list(MODES),
        "lengths": {name: list(sizes) for name, sizes in LENGTHS.items()},
        "window": WINDOW,
        "max_sequence": MAX_SEQUENCE,
    }


def parse_stream(stream):
    """Fold one CXL IDE stream context."""
    if not isinstance(stream, dict) or set(stream) != STREAM_FIELDS:
        raise ValueError(ERROR)
    stream_id = _hex(stream["stream_id"], 4)
    if stream["mode"] not in MODES:
        raise ValueError(ERROR)
    key_id = _hex(stream["key_id"], 8)
    epoch = _hex(stream["epoch"], 4)
    iv_seed = _hex(stream["iv_seed"], 16)
    if iv_seed == "0" * 16:
        raise ValueError(ERROR)
    return {
        "stream_id": stream_id,
        "mode": stream["mode"],
        "key_id": key_id,
        "epoch": epoch,
        "iv_seed": iv_seed,
    }


def parse_key(material, mode="standard"):
    """Fold one link key for the requested key mode."""
    if mode not in MODES:
        raise ValueError(ERROR)
    if not isinstance(material, str) or not material.isascii():
        raise ValueError(ERROR)
    if len(material) not in LENGTHS[mode]:
        raise ValueError(ERROR)
    if any(char not in HEX for char in material):
        raise ValueError(ERROR)
    return material


def initial_vector(stream, counter):
    """Build the per-packet IV from the stream context and the packet counter."""
    folded = parse_stream(stream)
    tick = _count(counter, MAX_SEQUENCE)
    material = "|".join(
        (
            "iv",
            folded["stream_id"],
            folded["key_id"],
            folded["epoch"],
            folded["iv_seed"],
            "%08x" % tick,
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:16]


def derive_key(stream, material):
    """Derive the link key bound to the stream context."""
    folded = parse_stream(stream)
    secret = parse_key(material, folded["mode"])
    salt = "|".join(
        (
            "cxl-ide",
            folded["mode"],
            folded["stream_id"],
            folded["key_id"],
            folded["epoch"],
            secret,
        )
    )
    return hashlib.sha256(salt.encode("ascii")).hexdigest()


def replay(window, sequence):
    """Slide the replay window over one packet sequence number."""
    if not isinstance(window, dict) or set(window) != WINDOW_FIELDS:
        raise ValueError(ERROR)
    highest = _count(window["highest"], MAX_SEQUENCE)
    bits = _count(window["bits"], 0xFF)
    seq = _count(sequence, MAX_SEQUENCE)
    if seq > highest:
        shift = seq - highest
        if shift >= WINDOW:
            updated = 1
        else:
            updated = ((bits << shift) | 1) & 0xFF
        return {"highest": seq, "bits": updated, "accepted": True, "reason": ""}
    offset = highest - seq
    if offset >= WINDOW:
        return {"highest": highest, "bits": bits, "accepted": False, "reason": "stale"}
    if bits >> offset & 1:
        return {"highest": highest, "bits": bits, "accepted": False, "reason": "replay"}
    return {
        "highest": highest,
        "bits": bits | (1 << offset),
        "accepted": True,
        "reason": "",
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "stream": "",
        "key": "",
        "iv": "",
        "window": {"highest": 0, "bits": 0},
        "accepted": False,
    }


def run_link(request, policy=DEFAULT_POLICY):
    """Walk stream, key, iv, window and activate."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        stream = parse_stream(request["stream"])
    except (ValueError, TypeError):
        return _reject("stream", "stream_invalid")
    try:
        material = parse_key(request["material"], stream["mode"])
        if policy == "strict" and len(material) != 64:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("key", "key_invalid")
    try:
        expected = initial_vector(stream, request["counter"])
        if _hex(request["iv"], 16) != expected:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("iv", "iv_mismatch")
    try:
        moved = replay(request["window"], request["sequence"])
    except (ValueError, TypeError):
        return _reject("window", "window_invalid")
    if not moved["accepted"]:
        failed = _reject("window", moved["reason"])
        failed["window"] = {"highest": moved["highest"], "bits": moved["bits"]}
        return failed
    return {
        "state": "active",
        "stage": "activate",
        "reason": "",
        "stages": list(STAGES),
        "stream": stream["stream_id"],
        "key": derive_key(stream, material),
        "iv": expected,
        "window": {"highest": moved["highest"], "bits": moved["bits"]},
        "accepted": True,
    }