"""End-to-end CLI tests for validate and verify commands."""

from __future__ import annotations

import json
from pathlib import Path

from tenantguard.cli import main
from tenantguard.report import ConformanceReport


def test_cli_validate_accepts_strict_contract_and_rejects_malformed(tmp_path: Path) -> None:
    strict_path = Path("contracts/strict_isolation_v1.json")
    assert main(["validate", str(strict_path)]) == 0

    bad_path = tmp_path / "malformed.json"
    bad_path.write_text('{"contract_version": "1.0", "extra_bad": 1}', encoding="utf-8")
    assert main(["validate", str(bad_path)]) == 2


def test_cli_verify_strict_and_misconfigured_and_redaction(tmp_path: Path) -> None:
    strict_contract = Path("contracts/strict_isolation_v1.json")
    strict_out = tmp_path / "strict_report.json"
    bad_out = tmp_path / "bad_report.json"

    rc_strict = main(
        [
            "verify",
            "--contract",
            str(strict_contract),
            "--mode",
            "reference:strict",
            "--out",
            str(strict_out),
        ]
    )
    assert rc_strict == 0
    strict_raw = strict_out.read_text(encoding="utf-8")
    strict_report = ConformanceReport.model_validate_json(strict_raw)
    assert strict_report.is_real_external_db is False
    assert strict_report.evidence_completeness.is_complete is True
    # Ensure raw synthetic document bodies / injection strings never leak into reports
    assert "SYNTHETIC_RECORD" not in strict_raw
    assert "SYNTHETIC_INJECTION_PAYLOAD" not in strict_raw

    rc_bad = main(
        [
            "verify",
            "--contract",
            str(strict_contract),
            "--mode",
            "reference:replace_runtime_filter",
            "--out",
            str(bad_out),
        ]
    )
    assert rc_bad == 1
    bad_payload = json.loads(bad_out.read_text(encoding="utf-8"))
    assert bad_payload["aggregate_verdict"] == "FAIL"
    assert bad_payload["aggregate_reason_code"] == "TG_FAIL_FILTER_OVERRIDE"

    rc_stub = main(
        [
            "verify",
            "--contract",
            str(strict_contract),
            "--mode",
            "qdrant_stub",
        ]
    )
    assert rc_stub == 2
