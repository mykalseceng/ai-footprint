"""Claude Desktop's cached device check flag, using synthetic feature data only."""

import gzip
import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ai_footprint.audit import run_audit
from ai_footprint.harnesses.claude_desktop import umber_finch
from ai_footprint.harnesses.common import Context
from ai_footprint.reporting import dashboard, document, report_html
from ai_footprint.reporting.report_text import Style, render_doctor
from tests.conftest import FakeSystem, build_claude_desktop_home

HEADER = bytes.fromhex("434c4603009ab7e2")
FLAG = "4002574122"


def snapshot(**changes):
    data = {
        "timestamp": 1_790_000_000_000,
        "mode": "1p",
        "orgUuid": "private-org",
        "features": {FLAG: {"value": False}, "unrelated": "private-value"},
        **changes,
    }
    return HEADER + gzip.compress(json.dumps(data).encode())


@pytest.mark.parametrize(
    ("value", "state", "status"), [(True, "enabled", "REVIEW"), (False, "disabled", "clear")]
)
def test_flag_in_doctor_and_reports(tmp_path: Path, value, state, status):
    support = build_claude_desktop_home(tmp_path)
    path = support / "fcache"
    timestamp = int(time.time()) - 60
    flag = {"value": value, "on": value, "off": not value, "source": "defaultValue"}
    raw = snapshot(timestamp=timestamp * 1000, features={FLAG: flag, "extra": "private-value"})
    path.write_bytes(raw)
    audit, checklist = run_audit(
        system=FakeSystem(), home=tmp_path, tools=["claude_desktop"], scan=False
    )
    [row] = [c for c in checklist if "Umber Finch" in c.check]
    assert bool(row.found) is value
    assert not row.unchecked
    assert all(e in audit.tools[0].exposures for e in row.found)
    text, _ = render_doctor(audit, checklist, Style(enabled=False))
    assert status in next(line for line in text.splitlines() if "Umber Finch" in line)
    doc = document.build(audit, checklist)
    [setting] = [s for s in doc["tools"][0]["settings"] if s["key"] == "Umber Finch"]
    assert setting["value"] == state and setting["concern"] is value
    assert setting["as_of"] == datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d %H:%M UTC")
    html = report_html.render(audit, checklist, doc["views"])
    for output in (text, json.dumps(doc), html, dashboard.render(doc)):
        assert f"Umber Finch device check flag {state}" in output
        assert "private-org" not in output and "private-value" not in output
    assert path.read_bytes() == raw


@pytest.mark.parametrize(
    "raw",
    [
        None,
        b"bad header",
        HEADER + b"bad gzip",
        snapshot()[:-3],
        HEADER + gzip.compress(b"bad json"),
        HEADER + gzip.compress(b"[]"),
        HEADER + gzip.compress(b" " * (4 * 1024 * 1024) + b"{}"),
        snapshot(mode="3p"),
        snapshot(timestamp=None),
        snapshot(timestamp=1_790_000_000_001),
        snapshot(timestamp=1_790_000_000_000 - 86_400_001),
        snapshot(features={}),
        snapshot(features={FLAG: {"value": "false"}}),
        snapshot(features={FLAG: {"value": 0}}),
        snapshot(features={FLAG: {"value": False, "on": True}}),
        snapshot(features={FLAG: {"value": True, "off": True}}),
    ],
    ids=[
        "missing",
        "header",
        "gzip",
        "truncated",
        "json",
        "list",
        "oversized",
        "mode",
        "no-time",
        "future",
        "expired",
        "absent",
        "string",
        "integer",
        "bad-on",
        "bad-off",
    ],
)
def test_unreliable_cache_is_unknown(tmp_path: Path, raw):
    app = tmp_path / "app.asar"
    app.write_bytes(b"umber-finch.bin 4002574122")
    if raw is not None:
        (tmp_path / "fcache").write_bytes(raw)
    ctx = Context(home=tmp_path, system=FakeSystem(), now=1_790_000_000)
    result = umber_finch.read(ctx, str(app), tmp_path)
    assert result.value == "unknown" and result.note and not result.concern


def test_unrecognized_app_cannot_confirm_cached_flag(tmp_path: Path):
    support = build_claude_desktop_home(tmp_path)
    (support / "fcache").write_bytes(snapshot(timestamp=int(time.time() * 1000)))
    app = tmp_path / "Applications/Claude.app/Contents/Resources/app.asar"
    app.write_bytes(b"umber-finch.bin")
    _, checklist = run_audit(
        system=FakeSystem(), home=tmp_path, tools=["claude_desktop"], scan=False
    )
    [row] = [c for c in checklist if "Umber Finch" in c.check]
    assert row.unchecked and "installed app" in row.unchecked and not row.found
