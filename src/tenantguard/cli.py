"""Minimal CLI for TenantGuard contract validation and isolation verification."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from pydantic import ValidationError

from tenantguard.contracts import IsolationContract, ReasonCode
from tenantguard.ports import (
    CachePortConfig,
    OpenFGAPortConfig,
    QdrantPortConfig,
    RetrievalAdapter,
    UnimplementedQdrantAdapter,
    UnsupportedCapabilityError,
    redact_url_credentials,
)
from tenantguard.reference import InMemoryReferenceAdapter, preset_fault_config
from tenantguard.runner import ExperimentRunner


def load_contract(contract_path: Path) -> IsolationContract:
    """Load and strictly validate a versioned IsolationContract JSON file."""
    raw = contract_path.read_text(encoding="utf-8")
    return IsolationContract.model_validate_json(raw)


def resolve_adapter(
    mode: str,
    *,
    qdrant_url: str | None = None,
    openfga_url: str | None = None,
    redis_url: str | None = None,
) -> RetrievalAdapter:
    """Instantiate an adapter by CLI mode string."""
    if mode == "qdrant_stub":
        return UnimplementedQdrantAdapter()
    if mode == "qdrant_live" or mode.startswith("qdrant_live:"):
        from tenantguard.adapters.qdrant import QdrantLiveAdapter, preset_live_fault_config

        preset = mode.split(":", 1)[1] if ":" in mode else "strict"
        return QdrantLiveAdapter(
            qdrant_config=QdrantPortConfig(
                url=qdrant_url or os.environ.get("TENANTGUARD_QDRANT_URL", "http://127.0.0.1:6333")
            ),
            openfga_config=OpenFGAPortConfig(
                api_url=openfga_url
                or os.environ.get("TENANTGUARD_OPENFGA_URL", "http://127.0.0.1:8080")
            ),
            cache_config=CachePortConfig(
                url=redis_url or os.environ.get("TENANTGUARD_REDIS_URL", "redis://127.0.0.1:6379/0")
            ),
            faults=preset_live_fault_config(preset),
        )
    if mode.startswith("reference:"):
        preset = mode.split(":", 1)[1]
        return InMemoryReferenceAdapter(faults=preset_fault_config(preset))
    if mode == "reference":
        return InMemoryReferenceAdapter(faults=preset_fault_config("strict"))
    return InMemoryReferenceAdapter(faults=preset_fault_config(mode))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tenantguard",
        description="TenantGuard: Deterministic multi-tenant RAG isolation conformance CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate_cmd = sub.add_parser("validate", help="Validate an isolation contract file.")
    validate_cmd.add_argument("contract", type=Path, help="Path to IsolationContract JSON.")

    verify_cmd = sub.add_parser("verify", help="Run isolation conformance verification.")
    verify_cmd.add_argument("--contract", type=Path, required=True, help="Contract JSON path.")
    verify_cmd.add_argument(
        "--mode",
        default="reference:strict",
        help=(
            "Target mode: reference[:preset], qdrant_stub, or qdrant_live[:preset] "
            "(strict, omit_tenant_filter, replace_runtime_filter, stale_authz_cache, "
            "skip_delete_in_qdrant, shared_unpartitioned_cache, fail_open_authz, "
            "intermediate_leak_only, unsafe_context_assembly, post_filter_starvation)"
        ),
    )
    verify_cmd.add_argument("--qdrant-url", default=None, help="Qdrant HTTP URL.")
    verify_cmd.add_argument("--openfga-url", default=None, help="OpenFGA HTTP URL.")
    verify_cmd.add_argument("--redis-url", default=None, help="Redis URL.")
    verify_cmd.add_argument("--out", type=Path, default=None, help="Output JSON report path.")

    bench_cmd = sub.add_parser("benchmark", help="Run lightweight M2 live benchmarks.")
    bench_cmd.add_argument("--contract", type=Path, required=True, help="Contract JSON path.")
    bench_cmd.add_argument("--runs", type=int, default=5, help="Matched repetitions.")
    bench_cmd.add_argument("--qdrant-url", default=None, help="Qdrant HTTP URL.")
    bench_cmd.add_argument("--openfga-url", default=None, help="OpenFGA HTTP URL.")
    bench_cmd.add_argument("--redis-url", default=None, help="Redis URL.")
    bench_cmd.add_argument("--out", type=Path, required=True, help="Output benchmark JSON path.")
    return parser


def _cmd_validate(contract_path: Path) -> int:
    try:
        contract = load_contract(contract_path)
    except (OSError, ValidationError, ValueError) as exc:
        payload = {
            "valid": False,
            "reason_code": ReasonCode.TG_ERROR_CONTRACT_INVALID.value,
            "error": redact_url_credentials(str(exc)),
        }
        print(json.dumps(payload, indent=2))
        return 2

    payload = {
        "valid": True,
        "contract_id": contract.contract_id,
        "contract_version": contract.contract_version,
        "required_invariants": [inv.value for inv in contract.required_invariants],
        "mandatory_checks": [chk.value for chk in contract.mandatory_checks],
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_verify(
    contract_path: Path,
    mode: str,
    out_path: Path | None,
    *,
    qdrant_url: str | None = None,
    openfga_url: str | None = None,
    redis_url: str | None = None,
) -> int:
    try:
        contract = load_contract(contract_path)
        adapter = resolve_adapter(
            mode,
            qdrant_url=qdrant_url,
            openfga_url=openfga_url,
            redis_url=redis_url,
        )
    except UnsupportedCapabilityError as exc:
        print(
            json.dumps(
                {
                    "verdict": "UNSUPPORTED",
                    "reason_code": ReasonCode.TG_UNSUPPORTED_CAPABILITY.value,
                    "error": redact_url_credentials(str(exc)),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2
    except (OSError, ValidationError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "verdict": "ERROR",
                    "reason_code": ReasonCode.TG_ERROR_CONTRACT_INVALID.value,
                    "error": redact_url_credentials(str(exc)),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2

    report = ExperimentRunner(contract=contract, adapter=adapter).run()
    serialized = report.model_dump_json(indent=2)

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized + "\n", encoding="utf-8")

    summary = {
        "contract_id": report.contract_id,
        "dataset_id": report.dataset_id,
        "adapter_id": report.adapter_id,
        "is_real_external_db": report.is_real_external_db,
        "aggregate_verdict": report.aggregate_verdict.value,
        "aggregate_reason_code": report.aggregate_reason_code.value,
        "exit_code": report.exit_code,
        "total_probes": report.evidence_completeness.total_probes,
        "evidence_complete": report.evidence_completeness.is_complete,
        "unauthorized_doc_ids": list(report.unauthorized_doc_ids),
        "invariants": {
            res.invariant_id.value: {
                "verdict": res.verdict.value,
                "reason_code": res.reason_code.value,
            }
            for res in report.invariant_results
        },
    }
    print(json.dumps(summary, indent=2))
    return report.exit_code


def _cmd_benchmark(
    contract_path: Path,
    runs: int,
    out_path: Path,
    *,
    qdrant_url: str | None = None,
    openfga_url: str | None = None,
    redis_url: str | None = None,
) -> int:
    from tenantguard.benchmark import run_live_benchmark

    try:
        contract = load_contract(contract_path)
        result = run_live_benchmark(
            contract,
            repetitions=runs,
            qdrant_url=qdrant_url
            or os.environ.get("TENANTGUARD_QDRANT_URL", "http://127.0.0.1:6333"),
            openfga_url=openfga_url
            or os.environ.get("TENANTGUARD_OPENFGA_URL", "http://127.0.0.1:8080"),
            redis_url=redis_url
            or os.environ.get("TENANTGUARD_REDIS_URL", "redis://127.0.0.1:6379/0"),
        )
    except UnsupportedCapabilityError as exc:
        print(
            json.dumps(
                {
                    "verdict": "UNSUPPORTED",
                    "reason_code": ReasonCode.TG_UNSUPPORTED_CAPABILITY.value,
                    "error": redact_url_credentials(str(exc)),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2
    except (OSError, ValidationError, ValueError) as exc:
        print(
            json.dumps({"error": redact_url_credentials(str(exc))}, indent=2),
            file=sys.stderr,
        )
        return 2

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "contract_id": result.contract_id,
                "repetitions": result.repetitions,
                "strict_pass_rate": result.strict_pass_rate,
                "negative_control_detection_rate": result.negative_control_detection_rate,
                "metrics": {k: v.model_dump() for k, v in result.summaries.items()},
            },
            indent=2,
        )
    )
    return 0 if result.strict_pass_rate == 1.0 else 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "validate":
        return _cmd_validate(args.contract)
    if args.command == "verify":
        return _cmd_verify(
            args.contract,
            args.mode,
            args.out,
            qdrant_url=args.qdrant_url,
            openfga_url=args.openfga_url,
            redis_url=args.redis_url,
        )
    if args.command == "benchmark":
        return _cmd_benchmark(
            args.contract,
            args.runs,
            args.out,
            qdrant_url=args.qdrant_url,
            openfga_url=args.openfga_url,
            redis_url=args.redis_url,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
