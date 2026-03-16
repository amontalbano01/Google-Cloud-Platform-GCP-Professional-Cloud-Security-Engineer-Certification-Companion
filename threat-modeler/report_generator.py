"""
Report Generator - Converts threat model data into formatted reports.

Supports: Markdown, JSON, and plain-text summary output formats.
"""

import json
from datetime import datetime
from typing import Optional


SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
}

SEVERITY_BADGE = {
    "CRITICAL": "**`CRITICAL`**",
    "HIGH": "**`HIGH`**",
    "MEDIUM": "`MEDIUM`",
    "LOW": "`LOW`",
}

RISK_OVERALL_LABEL = {
    "CRITICAL": "CRITICAL RISK - Immediate action required",
    "HIGH": "HIGH RISK - Prioritize remediation",
    "MEDIUM": "MEDIUM RISK - Address in current sprint/quarter",
    "LOW": "LOW RISK - Monitor and track",
}


class ReportGenerator:
    def __init__(self, threat_model: dict):
        self.model = threat_model
        self.meta = threat_model["metadata"]
        self.stats = threat_model["statistics"]
        self.summary = threat_model["executive_summary"]
        self.threats = threat_model["threats"]
        self.paths = threat_model["attack_paths"]
        self.service_details = threat_model["service_details"]

    # ─── JSON ─────────────────────────────────────────────────────────────────

    def to_json(self) -> str:
        return json.dumps(self.model, indent=2, default=str)

    # ─── Summary Text ─────────────────────────────────────────────────────────

    def to_summary(self) -> str:
        lines = [
            "GCP THREAT MODEL SUMMARY",
            "=" * 60,
            f"Project:     {self.meta['project']}",
            f"Generated:   {self.meta['generated_at']}",
            f"Services:    {', '.join(self.meta['services_reviewed'])}",
            f"Overall Risk: {self.summary['overall_risk']}",
            "",
            "THREAT COUNTS",
            "-" * 40,
            f"  Total Threats:       {self.stats['total_threats']}",
            f"  Critical:            {self.summary['critical_threats']}",
            f"  High:               {self.summary['high_threats']}",
            f"  Medium:             {self.summary['medium_threats']}",
            f"  Low:                {self.summary['low_threats']}",
            f"  ATT&CK Techniques:  {self.stats['total_techniques']}",
            f"  NIST Controls:      {self.stats['total_nist_controls']}",
            "",
            "KEY FINDINGS",
            "-" * 40,
        ]
        for finding in self.summary["key_findings"]:
            lines.append(f"  * {finding}")

        lines += ["", "TOP RISKS", "-" * 40]
        for risk in self.summary["top_risks"]:
            lines.append(f"  [{risk['severity']}] {risk['service']}: {risk['threat']} (score: {risk['risk_score']})")

        lines += ["", "PRIORITIZED RECOMMENDATIONS", "-" * 40]
        for rec in self.summary["recommended_priorities"]:
            lines.append(f"  {rec['priority']}. [{rec['nist_control']}] {rec['control_name']}")
            lines.append(f"     Action: {rec['gcp_action']}")
            lines.append("")

        return "\n".join(lines)

    # ─── Markdown ─────────────────────────────────────────────────────────────

    def to_markdown(self) -> str:
        sections = [
            self._md_header(),
            self._md_executive_summary(),
            self._md_statistics(),
            self._md_attack_paths(),
            self._md_threats_table(),
            self._md_threat_details(),
            self._md_service_details(),
            self._md_nist_control_summary(),
            self._md_recommendations(),
            self._md_footer(),
        ]
        return "\n\n".join(s for s in sections if s)

    def _md_header(self) -> str:
        ts = self.meta["generated_at"]
        services = ", ".join(f"`{s}`" for s in self.meta["services_reviewed"])
        return f"""# GCP Threat Model Report

| Field | Value |
|-------|-------|
| **Project** | {self.meta['project']} |
| **Generated** | {ts} |
| **ATT&CK Version** | {self.meta['attack_framework']} |
| **NIST Framework** | {self.meta['nist_framework']} |
| **Services Reviewed** | {services} |
| **Overall Risk** | **{self.summary['overall_risk']}** |

---
"""

    def _md_executive_summary(self) -> str:
        risk = self.summary["overall_risk"]
        label = RISK_OVERALL_LABEL.get(risk, risk)

        findings_md = "\n".join(f"- {f}" for f in self.summary["key_findings"])

        top_risks_rows = "\n".join(
            f"| {r['severity']} | {r['service']} | {r['threat']} | {r['risk_score']}/12 |"
            for r in self.summary["top_risks"]
        )

        return f"""## Executive Summary

> **Overall Risk Level: {label}**

### Key Findings

{findings_md}

### Top Risks

| Severity | Service | Threat | Risk Score |
|----------|---------|--------|------------|
{top_risks_rows}
"""

    def _md_statistics(self) -> str:
        by_sev = self.stats["by_severity"]
        by_svc = self.stats["by_service"]

        svc_rows = "\n".join(
            f"| `{svc}` | {count} |"
            for svc, count in sorted(by_svc.items(), key=lambda x: -x[1])
        )

        technique_list = ", ".join(f"`{t}`" for t in self.stats["unique_techniques"])
        nist_list = ", ".join(f"`{c}`" for c in self.stats["applicable_nist_controls"])
        stride_list = ", ".join(self.stats["stride_categories_identified"])

        return f"""## Threat Statistics

| Metric | Count |
|--------|-------|
| Total Threats | **{self.stats['total_threats']}** |
| Critical | {by_sev.get('CRITICAL', 0)} |
| High | {by_sev.get('HIGH', 0)} |
| Medium | {by_sev.get('MEDIUM', 0)} |
| Low | {by_sev.get('LOW', 0)} |
| ATT&CK Techniques Mapped | {self.stats['total_techniques']} |
| NIST SP 800-53 Controls | {self.stats['total_nist_controls']} |
| STRIDE Categories | {self.stats['stride_coverage']} |

### Threats by Service

| Service | Threat Count |
|---------|-------------|
{svc_rows}

### ATT&CK Techniques Identified

{technique_list}

### NIST SP 800-53 Controls Applicable

{nist_list}

### STRIDE Categories Identified

{stride_list}
"""

    def _md_attack_paths(self) -> str:
        if not self.paths:
            return ""

        path_sections = []
        for i, path in enumerate(self.paths, 1):
            services = ", ".join(f"`{s}`" for s in path["services_involved"])
            techniques = ", ".join(f"`{t}`" for t in path["mitre_techniques"])
            nist_ctrls = ", ".join(f"`{c}`" for c in path["nist_controls"])
            steps_md = "\n".join(f"   {step}" for step in path["steps"])

            path_sections.append(f"""### Path {i}: {path['name']}

**Severity:** {path['severity']}
**Services:** {services}

{path['description']}

**Attack Steps:**
{steps_md}

**ATT&CK Techniques:** {techniques}
**NIST Controls to Apply:** {nist_ctrls}
""")

        return "## Multi-Step Attack Paths\n\n" + "\n---\n".join(path_sections)

    def _md_threats_table(self) -> str:
        rows = []
        for t in self.threats[:50]:  # cap at 50 for readability
            techniques = ", ".join(f"`{x}`" for x in t["attack_techniques"]) or "-"
            nist = ", ".join(f"`{c}`" for c in t["nist_controls"][:4]) or "-"
            rows.append(
                f"| `{t['service']}` | {SEVERITY_BADGE[t['severity']]} "
                f"| {t['stride_category']} | {t['tactic']} "
                f"| {techniques} | {nist} |"
            )

        rows_md = "\n".join(rows)
        return f"""## Threat Matrix

| Service | Severity | STRIDE | ATT&CK Tactic | Techniques | NIST Controls |
|---------|----------|--------|---------------|------------|---------------|
{rows_md}
"""

    def _md_threat_details(self) -> str:
        sections = ["## Threat Detail Analysis"]

        current_service = None
        for t in self.threats:
            if t["service"] != current_service:
                current_service = t["service"]
                svc_name = t["service_name"]
                sections.append(f"\n### {svc_name} (`{t['service']}`)\n")

            techniques_md = (
                ", ".join(f"[{x}](https://attack.mitre.org/techniques/{x.replace('.', '/')})" for x in t["attack_techniques"])
                or "_STRIDE-derived_"
            )
            mitigations_md = "\n".join(f"  - {m}" for m in t.get("mitigations", [])) or "  - See GCP security controls below"
            controls_md = "\n".join(f"  - {c}" for c in t.get("gcp_security_controls", []))
            detections_md = "\n".join(f"  - {d}" for d in t.get("detections", [])) or "  - Enable audit logging for this service"
            nist_md = ", ".join(f"`{c}`" for c in t.get("nist_controls", [])) or "-"
            actors_md = ", ".join(t.get("threat_actors", [])) or "-"

            sections.append(f"""#### {t['technique_name']}

| Field | Value |
|-------|-------|
| **ID** | `{t['id']}` |
| **Severity** | {SEVERITY_BADGE[t['severity']]} |
| **Likelihood** | {t['likelihood']} |
| **Risk Score** | {t['risk_score']}/12 |
| **STRIDE** | {t['stride_category']} |
| **ATT&CK Tactic** | {t['tactic']} |
| **Techniques** | {techniques_md} |
| **Threat Actors** | {actors_md} |
| **NIST Controls** | {nist_md} |

**Context:** {t.get('gcp_context', t.get('technique_description', ''))}

**Mitigations:**
{mitigations_md}

**GCP Security Controls:**
{controls_md}

**Detection Guidance:**
{detections_md}

""")

        return "\n".join(sections)

    def _md_service_details(self) -> str:
        sections = ["## Service Security Profiles"]

        for svc_id, detail in self.service_details.items():
            surface_md = "\n".join(f"  - {s}" for s in detail["attack_surface"])
            controls_md = "\n".join(f"  - {c}" for c in detail["security_controls"])
            roles_md = "\n".join(f"  - `{r}`" for r in detail["recommended_iam_roles"])
            compliance_md = ", ".join(f"`{c}`" for c in detail["compliance_requirements"])

            techniques_md = ""
            if "mitre_techniques" in detail:
                techniques_md = "\n**ATT&CK Techniques:**\n" + ", ".join(
                    f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')})"
                    for t in detail["mitre_techniques"]
                )

            nist_md = ""
            if "nist_controls" in detail:
                nist_md = "\n**Applicable NIST Controls:** " + ", ".join(
                    f"`{c}`" for c in detail["nist_controls"]
                )

            sections.append(f"""### {detail['name']} (`{svc_id}`)

**Category:** {detail['category']} | **Compliance:** {compliance_md}

{detail['description']}

**Attack Surface:**
{surface_md}

**Recommended Security Controls:**
{controls_md}

**Minimum Required IAM Roles:**
{roles_md}
{techniques_md}
{nist_md}
""")

        return "\n".join(sections)

    def _md_nist_control_summary(self) -> str:
        controls = self.stats.get("applicable_nist_controls", [])
        if not controls:
            return ""

        rows = []
        for ctrl_id in controls:
            family_prefix = ctrl_id.split("-")[0]
            family = None
            control = None

            for fam_id, fam_data in self.model.get("metadata", {}).get("_nist_families", {}).items():
                pass

            # Try to find control details from service details context
            rows.append(f"| `{ctrl_id}` | See NIST SP 800-53 Rev 5 |")

        rows_md = "\n".join(rows)
        return f"""## NIST SP 800-53 Control Applicability

The following NIST SP 800-53 Rev 5 controls are applicable to the reviewed services:

| Control | Description |
|---------|-------------|
{rows_md}

> Reference: [NIST SP 800-53 Rev 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
"""

    def _md_recommendations(self) -> str:
        recs = self.summary.get("recommended_priorities", [])
        if not recs:
            return ""

        rows = "\n".join(
            f"| {r['priority']} | `{r['nist_control']}` | {r['control_name']} | {r['gcp_action']} |"
            for r in recs
        )

        return f"""## Prioritized Remediation Recommendations

| Priority | NIST Control | Control Name | GCP Implementation Action |
|----------|-------------|--------------|---------------------------|
{rows}
"""

    def _md_footer(self) -> str:
        return f"""---

## References

| Framework | Resource |
|-----------|----------|
| MITRE ATT&CK for Cloud | https://attack.mitre.org/matrices/enterprise/cloud/ |
| NIST SP 800-53 Rev 5 | https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final |
| NIST Cybersecurity Framework 2.0 | https://www.nist.gov/cyberframework |
| GCP Security Best Practices | https://cloud.google.com/security/best-practices |
| GCP Security Command Center | https://cloud.google.com/security-command-center |
| GCP CIS Benchmark | https://www.cisecurity.org/benchmark/google_cloud_computing_platform |
| STRIDE Threat Modeling | https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats |

_Report generated by GCP Threat Modeler_
_ATT&CK® is a registered trademark of The MITRE Corporation_
"""
