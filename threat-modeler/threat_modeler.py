#!/usr/bin/env python3
"""
GCP Threat Modeler - MITRE ATT&CK and NIST SP 800-53 Aligned
=============================================================
Generates comprehensive threat models for GCP architectures by mapping
services to ATT&CK techniques, NIST controls, and STRIDE categories.

Usage:
    python threat_modeler.py --services compute-engine cloud-storage cloud-iam
    python threat_modeler.py --services gke --output-format markdown
    python threat_modeler.py --list-services
    python threat_modeler.py --interactive
"""

import argparse
import json
import sys
import os
from pathlib import Path
from datetime import datetime
from typing import Optional

from report_generator import ReportGenerator
from threat_engine import ThreatEngine


CONFIG_DIR = Path(__file__).parent / "config"
OUTPUT_DIR = Path(__file__).parent / "output"


def load_config(filename: str) -> dict:
    path = CONFIG_DIR / filename
    with open(path) as f:
        return json.load(f)


def list_services(gcp_data: dict) -> None:
    print("\nAvailable GCP Services for Threat Modeling:")
    print("=" * 55)
    by_category: dict[str, list] = {}
    for svc_id, svc in gcp_data["services"].items():
        cat = svc["category"]
        by_category.setdefault(cat, []).append((svc_id, svc["name"]))

    for category, services in sorted(by_category.items()):
        print(f"\n  [{category.upper()}]")
        for svc_id, name in sorted(services):
            print(f"    {svc_id:<30} {name}")
    print()


def interactive_mode(gcp_data: dict) -> list[str]:
    """Guided interactive service selection."""
    list_services(gcp_data)
    print("Enter service IDs to model (space-separated, or 'all' for all services):")
    user_input = input("> ").strip()

    if user_input.lower() == "all":
        return list(gcp_data["services"].keys())

    selected = user_input.split()
    valid = []
    for svc in selected:
        if svc in gcp_data["services"]:
            valid.append(svc)
        else:
            print(f"  Warning: '{svc}' not recognized, skipping.")
    return valid


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="GCP Threat Modeler - ATT&CK and NIST aligned",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  List available GCP services:
    python threat_modeler.py --list-services

  Model specific services (JSON output):
    python threat_modeler.py --services compute-engine gke cloud-storage

  Model with Markdown report:
    python threat_modeler.py --services compute-engine cloud-iam --format markdown

  Model everything with severity filter:
    python threat_modeler.py --services all --severity HIGH CRITICAL

  Interactive mode:
    python threat_modeler.py --interactive

  Filter by MITRE tactic:
    python threat_modeler.py --services gke --tactic initial-access lateral-movement

  Save to specific file:
    python threat_modeler.py --services vpc --output my-report.md --format markdown
        """,
    )

    parser.add_argument(
        "--services",
        nargs="+",
        metavar="SERVICE",
        help='GCP service IDs to model (use "all" for all services)',
    )
    parser.add_argument(
        "--list-services",
        action="store_true",
        help="List all available GCP services and exit",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Run in interactive mode to select services",
    )
    parser.add_argument(
        "--format",
        choices=["json", "markdown", "summary"],
        default="markdown",
        dest="output_format",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--severity",
        nargs="+",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=None,
        help="Filter threats by severity level (default: all)",
    )
    parser.add_argument(
        "--tactic",
        nargs="+",
        metavar="TACTIC",
        default=None,
        help="Filter by ATT&CK tactic (e.g. initial-access, lateral-movement)",
    )
    parser.add_argument(
        "--threat-actor",
        nargs="+",
        choices=["external-attacker", "malicious-insider", "compromised-account", "nation-state"],
        default=None,
        help="Filter by threat actor type",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Output file path (default: auto-generated in output/)",
    )
    parser.add_argument(
        "--no-nist",
        action="store_true",
        help="Exclude NIST SP 800-53 control mappings from report",
    )
    parser.add_argument(
        "--no-attack",
        action="store_true",
        help="Exclude MITRE ATT&CK technique mappings from report",
    )
    parser.add_argument(
        "--project-name",
        default="GCP Architecture",
        help="Name of the project/architecture being reviewed",
    )

    return parser.parse_args()


def resolve_services(args_services: list[str], gcp_data: dict) -> list[str]:
    if "all" in args_services:
        return list(gcp_data["services"].keys())

    valid = []
    for svc in args_services:
        if svc in gcp_data["services"]:
            valid.append(svc)
        else:
            print(f"Warning: Service '{svc}' not found. Use --list-services to see valid options.")
    return valid


def main() -> int:
    args = parse_args()

    # Load configuration data
    try:
        gcp_data = load_config("gcp_services.json")
        attack_data = load_config("attack_mappings.json")
        nist_data = load_config("nist_mappings.json")
    except FileNotFoundError as e:
        print(f"Error: Configuration file not found: {e}")
        print("Ensure you are running from the threat-modeler directory.")
        return 1

    if args.list_services:
        list_services(gcp_data)
        return 0

    # Determine which services to model
    if args.interactive:
        services = interactive_mode(gcp_data)
    elif args.services:
        services = resolve_services(args.services, gcp_data)
    else:
        print("Error: Specify --services, --interactive, or --list-services")
        return 1

    if not services:
        print("Error: No valid services selected.")
        return 1

    print(f"\nGCP Threat Modeler")
    print(f"{'=' * 50}")
    print(f"Project: {args.project_name}")
    print(f"Services under review ({len(services)}): {', '.join(services)}")
    print(f"ATT&CK Framework: {attack_data['framework']} v{attack_data['version']}")
    print(f"NIST Framework: {nist_data['framework']} {nist_data['version']}")
    if args.severity:
        print(f"Severity filter: {', '.join(args.severity)}")
    if args.tactic:
        print(f"Tactic filter: {', '.join(args.tactic)}")
    print()

    # Run threat analysis engine
    engine = ThreatEngine(gcp_data, attack_data, nist_data)
    threat_model = engine.analyze(
        services=services,
        project_name=args.project_name,
        severity_filter=args.severity,
        tactic_filter=args.tactic,
        actor_filter=args.threat_actor,
        include_attack=not args.no_attack,
        include_nist=not args.no_nist,
    )

    # Generate report
    OUTPUT_DIR.mkdir(exist_ok=True)
    generator = ReportGenerator(threat_model)

    if args.output:
        output_path = Path(args.output)
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ext = {"json": "json", "markdown": "md", "summary": "txt"}[args.output_format]
        output_path = OUTPUT_DIR / f"threat_model_{timestamp}.{ext}"

    if args.output_format == "json":
        content = generator.to_json()
    elif args.output_format == "markdown":
        content = generator.to_markdown()
    else:
        content = generator.to_summary()

    output_path.write_text(content, encoding="utf-8")

    # Print summary to console
    stats = threat_model["statistics"]
    print(f"Threat Model Complete")
    print(f"{'─' * 50}")
    print(f"Total threats identified:  {stats['total_threats']}")
    print(f"  Critical:                {stats['by_severity'].get('CRITICAL', 0)}")
    print(f"  High:                   {stats['by_severity'].get('HIGH', 0)}")
    print(f"  Medium:                 {stats['by_severity'].get('MEDIUM', 0)}")
    print(f"  Low:                    {stats['by_severity'].get('LOW', 0)}")
    print(f"ATT&CK techniques mapped:  {stats['total_techniques']}")
    print(f"NIST controls applicable:  {stats['total_nist_controls']}")
    print(f"STRIDE categories:         {stats['stride_coverage']}")
    print(f"\nReport saved to: {output_path}")
    print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
