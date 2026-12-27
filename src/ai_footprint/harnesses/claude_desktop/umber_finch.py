"""Read the cached Umber Finch decision without launching Claude Desktop."""

import gzip
import json
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ai_footprint.harnesses.common import Claim, Context
from ai_footprint.model import DeviceCheckFlag

# Desktop 20.3155.1 stores a gzip JSON snapshot after an eight-byte CLF v3 header.
_HEADER = bytes.fromhex("434c4603009ab7e2")
_MAX_BYTES = 4 * 1024 * 1024
_MAX_AGE_MS = 86_400_000
_FLAG = "4002574122"
_LABEL = "Umber Finch"
CLAIMS = (
    Claim("Umber Finch module", "umber-finch.bin"),
    Claim("Umber Finch feature flag", _FLAG),
)


def _unknown(reason: str) -> DeviceCheckFlag:
    return DeviceCheckFlag(_LABEL, "unknown", reason)


def _decision(snapshot: dict[str, Any], now: float) -> DeviceCheckFlag:
    if snapshot.get("mode") != "1p":
        return _unknown("No first-party feature snapshot in fcache")
    timestamp = snapshot.get("timestamp")
    now_ms = int(now * 1000)
    if not isinstance(timestamp, int) or not 0 <= now_ms - timestamp <= _MAX_AGE_MS:
        return _unknown("The fcache timestamp is missing, invalid or older than 24 hours")
    features = snapshot.get("features")
    flag = features.get(_FLAG) if isinstance(features, dict) else None
    if not isinstance(flag, dict):
        return _unknown("The feature cache has no entry for this flag")
    value = flag.get("value")
    if not isinstance(value, bool):
        return _unknown("No boolean decision for this flag in fcache")
    off = not value
    if flag.get("on", value) is not value or flag.get("off", off) is not off:
        return _unknown("Conflicting flag values in fcache")
    return DeviceCheckFlag(
        _LABEL,
        "enabled" if value else "disabled",
        "The flag in fcache can change remotely. It does not show whether a device check ran.",
        concern=value,
        as_of=datetime.fromtimestamp(timestamp / 1000, UTC).strftime("%Y-%m-%d %H:%M UTC"),
    )


def read(ctx: Context, binary: str, support: Path) -> DeviceCheckFlag:
    """Report a decision only for a recognized app and a recent, readable cache."""
    markers = [claim.marker for claim in CLAIMS]
    if not binary or not all(ctx.binary_has(binary, markers).values()):
        return _unknown("Could not confirm the module and flag in the installed app")
    path = support / "fcache"
    if not path.is_file():
        return _unknown("No feature cache file (fcache)")
    try:
        with path.open("rb") as stream:
            if stream.read(len(_HEADER)) != _HEADER:
                return _unknown("Unrecognized fcache format")
            with gzip.GzipFile(fileobj=stream, mode="rb") as data:
                raw = data.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            return _unknown("Feature cache exceeds the audit size limit")
        snapshot = json.loads(raw)
        return _decision(snapshot if isinstance(snapshot, dict) else {}, ctx.now)
    except (OSError, EOFError, ValueError, RecursionError, zlib.error):
        return _unknown("Could not read the feature cache (fcache)")
