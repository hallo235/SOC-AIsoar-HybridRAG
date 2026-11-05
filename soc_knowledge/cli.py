from __future__ import annotations

import argparse
import json
import sys

from .catalog import source_catalog
from .dry_run import run_knowledge_dry_run


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only cybersecurity knowledge source catalog and dry-run")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("catalog", help="List registered official sources and explicitly staged local files")
    dry_parser = subparsers.add_parser("dry-run", help="Validate one explicitly selected local knowledge source")
    dry_parser.add_argument("--source", required=True, choices=("mitre_attack_enterprise", "sigma_rules", "nvd_cve_2", "cisa_kev"))
    dry_parser.add_argument("--path", required=True, help="Path inside data/knowledge_sources")
    args = parser.parse_args()
    try:
        result = source_catalog() if args.command == "catalog" else run_knowledge_dry_run(args.source, args.path)
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc), "db_writes": 0, "vector_writes": 0, "network_calls": 0}, indent=2))
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if args.command == "catalog" or result.get("status") == "READY_FOR_REVIEW" else 1


if __name__ == "__main__":
    sys.exit(main())