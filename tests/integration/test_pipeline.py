"""Integration test: directory -> analysis -> report with traceability."""
from __future__ import annotations

import json
from pathlib import Path

from lfire.models import CapabilityProfile, RelClass
from lfire.pipeline import PipelineOptions, run_directory, write_reports

AUTH = """\
Dec 14 09:00:01 victim sshd[1]: Accepted publickey for alice from 203.0.113.7 port 1 ssh2
Dec 14 09:01:10 victim sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id
"""

UNIT = "[Unit]\nDescription=x\n[Service]\nExecStart=/usr/local/bin/backup.sh\nUser=root\n"
CRON = "0 3 * * * /usr/local/bin/backup.sh\n"


def _make(tmp: Path, anchor: str) -> Path:
    d = tmp / anchor
    d.mkdir()
    (d / "auth.log").write_text(AUTH)
    (d / "evil.service").write_text(UNIT)
    (d / "crontab").write_text(CRON)
    (d / "manifest.json").write_text(json.dumps({
        "case_id": f"case-{anchor}",
        "assume_year": 2026,
        "profile": "A2",
        "files": [{
            "path": "auth.log", "parser": "authlog",
            "artifact_path": "/var/log/auth.log", "integrity_anchor": anchor,
        }],
    }))
    return d


def test_full_pipeline_anchored_yields_entailed(tmp_path):
    d = _make(tmp_path, "external_remote")
    opts = PipelineOptions(profile=CapabilityProfile.A2_ROOT, include_all_orders=False)
    case, result = run_directory(d, opts)
    assert result.base_consistent is True
    assert case.observations
    assert any(p.classification == RelClass.ENTAILED for p in result.propositions)


def test_full_pipeline_local_root_abstains(tmp_path):
    d = _make(tmp_path, "local_unanchored")
    opts = PipelineOptions(profile=CapabilityProfile.A2_ROOT, include_all_orders=False)
    case, result = run_directory(d, opts)
    assert result.base_consistent is True
    exists = [p for p in result.propositions if p.kind == "existence"]
    assert exists and all(p.classification != RelClass.ENTAILED for p in exists)


def test_every_conclusion_traces_to_evidence(tmp_path):
    d = _make(tmp_path, "external_remote")
    opts = PipelineOptions(profile=CapabilityProfile.A2_ROOT)
    case, result = run_directory(d, opts)
    ids = {o.observation_id for o in case.observations}
    for p in result.propositions:
        for oid in p.supporting:
            assert oid in ids


def test_reports_written(tmp_path):
    d = _make(tmp_path, "external_remote")
    opts = PipelineOptions(profile=CapabilityProfile.A2_ROOT, include_all_orders=False)
    case, result = run_directory(d, opts)
    out = tmp_path / "out"
    written = write_reports(case, result, out, formats=("markdown", "json", "case"))
    assert Path(written["markdown"]).exists()
    md = Path(written["markdown"]).read_text()
    assert "Capability-aware evidence assessment" in md
    data = json.loads(Path(written["json"]).read_text())
    assert data["result"]["case_id"] == case.case_id
    assert data["result"]["base_consistent"] is True
