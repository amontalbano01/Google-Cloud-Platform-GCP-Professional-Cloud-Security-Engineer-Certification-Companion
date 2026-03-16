# GCP Threat Modeler

A CLI-based threat modeling tool for Google Cloud Platform (GCP) architectures that maps services to **MITRE ATT&CK for Cloud** techniques and **NIST SP 800-53 Rev 5** controls, while applying **STRIDE** threat categories.

## Overview

This tool helps security engineers and architects systematically identify threats to GCP services during design reviews, security assessments, or certification exam preparation. For each service under review, it generates:

- Mapped **MITRE ATT&CK** techniques (IaaS / Cloud matrix)
- Applicable **NIST SP 800-53 Rev 5** controls
- **STRIDE** threat category classification
- Multi-step **attack path** scenarios
- Prioritized **remediation recommendations**
- Actionable **GCP-specific detection guidance**

## Supported GCP Services

| Category | Services |
|----------|----------|
| **Compute** | `compute-engine`, `cloud-run`, `cloud-functions` |
| **Containers** | `gke` |
| **Storage** | `cloud-storage` |
| **Database** | `cloud-sql`, `bigquery` |
| **Identity** | `cloud-iam` |
| **Security** | `cloud-kms`, `secret-manager`, `cloud-logging` |
| **Networking** | `vpc` |
| **DevOps** | `artifact-registry` |

## Quick Start

```bash
# Python 3.10+ required - no external dependencies needed

# List all available services
python threat_modeler.py --list-services

# Model a GKE-based application
python threat_modeler.py --services gke artifact-registry cloud-iam

# Model a data pipeline (BigQuery + Cloud Storage)
python threat_modeler.py --services bigquery cloud-storage cloud-iam cloud-logging

# Full architecture review (all services)
python threat_modeler.py --services all --format markdown

# Filter to only critical and high severity threats
python threat_modeler.py --services compute-engine vpc --severity CRITICAL HIGH

# Filter by ATT&CK tactic
python threat_modeler.py --services all --tactic initial-access lateral-movement

# Filter by threat actor type
python threat_modeler.py --services cloud-iam cloud-storage \
  --threat-actor compromised-account malicious-insider

# Interactive mode (guided service selection)
python threat_modeler.py --interactive

# JSON output for SIEM/tool integration
python threat_modeler.py --services gke cloud-run --format json --output threats.json

# Custom project name and output file
python threat_modeler.py \
  --services compute-engine cloud-sql vpc \
  --project-name "Production API Platform" \
  --format markdown \
  --output reports/prod-api-threat-model.md
```

## Output Formats

| Format | Description |
|--------|-------------|
| `markdown` | Full threat model report with tables, links, and detail sections (default) |
| `json` | Machine-readable JSON for integration with other tools/SIEMs |
| `summary` | Brief plain-text summary for quick review |

## Framework Integration

### MITRE ATT&CK for Cloud

The tool maps to ATT&CK v14.1 techniques across the following IaaS/Cloud tactics:

| Tactic | Examples |
|--------|---------|
| Initial Access | T1190, T1078 |
| Persistence | T1525, T1136 |
| Privilege Escalation | T1548, T1611 |
| Defense Evasion | T1562, T1578, T1070 |
| Credential Access | T1552, T1528, T1555 |
| Discovery | T1580, T1619, T1613 |
| Lateral Movement | T1021 |
| Collection | T1530 |
| Exfiltration | T1537, T1048 |
| Impact | T1485, T1490, T1496 |

### NIST SP 800-53 Rev 5

Controls are mapped across all applicable families:

- **AC** - Access Control
- **AU** - Audit and Accountability
- **CA** - Assessment, Authorization, and Monitoring
- **CM** - Configuration Management
- **CP** - Contingency Planning
- **IA** - Identification and Authentication
- **IR** - Incident Response
- **MP** - Media Protection
- **RA** - Risk Assessment
- **SA** - System and Services Acquisition
- **SC** - System and Communications Protection
- **SI** - System and Information Integrity

### STRIDE Categories

Every threat is classified into a STRIDE category:

| STRIDE | Description |
|--------|-------------|
| **S**poofing | Identity impersonation (credential theft, token forgery) |
| **T**ampering | Data/config modification (log deletion, policy changes) |
| **R**epudiation | Denial of actions (log suppression, audit evasion) |
| **I**nformation Disclosure | Data exposure (bucket misconfiguration, over-permissive IAM) |
| **D**enial of Service | Availability disruption (resource deletion, DDoS) |
| **E**levation of Privilege | Permission escalation (IAM abuse, container escape) |

## Risk Scoring

Threats are scored using a simple risk matrix:

```
Risk Score = Severity Score × Likelihood Score

Severity:  CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1
Likelihood: HIGH=3, MEDIUM=2, LOW=1

Maximum score: 12 (CRITICAL severity + HIGH likelihood)
```

## Report Structure

Generated Markdown reports include:

1. **Header** - Project metadata and framework versions
2. **Executive Summary** - Overall risk, key findings, top risks
3. **Threat Statistics** - Counts by severity, service, tactic
4. **Multi-Step Attack Paths** - Realistic attack scenarios
5. **Threat Matrix** - Summary table of all threats
6. **Threat Detail Analysis** - Per-service detailed breakdown
7. **Service Security Profiles** - Attack surface and controls per service
8. **NIST Control Applicability** - Control mapping reference
9. **Prioritized Recommendations** - Top 10 actionable remediation steps
10. **References** - Links to ATT&CK, NIST, GCP documentation

## Architecture

```
threat-modeler/
├── threat_modeler.py      # Main CLI entry point
├── threat_engine.py       # Core analysis and correlation logic
├── report_generator.py    # Report formatting (Markdown/JSON/Text)
├── requirements.txt       # Python dependencies (none required)
├── config/
│   ├── gcp_services.json  # GCP service definitions and attack surfaces
│   ├── attack_mappings.json   # MITRE ATT&CK Cloud techniques (v14.1)
│   └── nist_mappings.json     # NIST SP 800-53 Rev 5 controls
└── output/                # Generated reports (auto-created)
```

## Extending the Tool

### Adding a New GCP Service

Edit `config/gcp_services.json` and add a new entry under `services`:

```json
"my-new-service": {
  "name": "My New Service",
  "description": "...",
  "category": "compute",
  "attack_surface": ["..."],
  "iam_roles": ["roles/..."],
  "security_controls": ["..."],
  "compliance_requirements": ["PCI-DSS"],
  "threat_actors": ["external-attacker"],
  "mitre_techniques": ["T1078", "T1190"]
}
```

### Adding a New ATT&CK Technique

Edit `config/attack_mappings.json` and add a new entry under `techniques`:

```json
"T1234": {
  "id": "T1234",
  "name": "New Technique",
  "tactic": "Initial Access",
  "description": "...",
  "gcp_context": "GCP-specific explanation...",
  "mitigations": ["M1032 - ..."],
  "detections": ["Monitor for..."],
  "severity": "HIGH",
  "likelihood": "MEDIUM",
  "gcp_services": ["compute-engine"]
}
```

## GCP Security Resources

- [Security Command Center](https://cloud.google.com/security-command-center)
- [GCP Security Best Practices](https://cloud.google.com/security/best-practices)
- [CIS GCP Benchmark](https://www.cisecurity.org/benchmark/google_cloud_computing_platform)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [NIST SP 800-53 Rev 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)

## License

See [LICENSE.txt](../LICENSE.txt) in the repository root.

ATT&CK® is a registered trademark of The MITRE Corporation.
