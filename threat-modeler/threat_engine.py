"""
Threat Engine - Core analysis logic for GCP threat modeling.

Integrates MITRE ATT&CK and NIST SP 800-53 data with GCP service definitions
to produce a comprehensive threat model.
"""

from datetime import datetime
from typing import Optional


# STRIDE category to ATT&CK tactic mappings
STRIDE_TO_TACTICS = {
    "Spoofing": ["initial-access", "credential-access"],
    "Tampering": ["defense-evasion", "impact"],
    "Repudiation": ["defense-evasion"],
    "Information Disclosure": ["collection", "exfiltration", "discovery"],
    "Denial of Service": ["impact"],
    "Elevation of Privilege": ["privilege-escalation", "persistence"],
}

# ATT&CK tactic to STRIDE reverse mapping
TACTIC_TO_STRIDE = {
    "initial-access": "Spoofing",
    "execution": "Elevation of Privilege",
    "persistence": "Elevation of Privilege",
    "privilege-escalation": "Elevation of Privilege",
    "defense-evasion": "Tampering",
    "credential-access": "Spoofing",
    "discovery": "Information Disclosure",
    "lateral-movement": "Elevation of Privilege",
    "collection": "Information Disclosure",
    "command-and-control": "Tampering",
    "exfiltration": "Information Disclosure",
    "impact": "Denial of Service",
}

# Risk score weights
SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
LIKELIHOOD_SCORE = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


class ThreatEngine:
    def __init__(self, gcp_data: dict, attack_data: dict, nist_data: dict):
        self.gcp_data = gcp_data
        self.attack_data = attack_data
        self.nist_data = nist_data

    def analyze(
        self,
        services: list[str],
        project_name: str,
        severity_filter: Optional[list[str]] = None,
        tactic_filter: Optional[list[str]] = None,
        actor_filter: Optional[list[str]] = None,
        include_attack: bool = True,
        include_nist: bool = True,
    ) -> dict:
        """Run full threat analysis and return threat model dict."""

        threats = []
        all_techniques: set[str] = set()
        all_nist_controls: set[str] = set()
        stride_coverage: set[str] = set()

        for svc_id in services:
            svc = self.gcp_data["services"].get(svc_id)
            if not svc:
                continue

            svc_threats = self._analyze_service(
                svc_id=svc_id,
                service=svc,
                severity_filter=severity_filter,
                tactic_filter=tactic_filter,
                actor_filter=actor_filter,
                include_attack=include_attack,
                include_nist=include_nist,
            )

            threats.extend(svc_threats)
            for t in svc_threats:
                all_techniques.update(t.get("attack_techniques", []))
                all_nist_controls.update(t.get("nist_controls", []))
                if t.get("stride_category"):
                    stride_coverage.add(t["stride_category"])

        # Sort threats: critical first, then by service
        threats.sort(key=lambda t: (-SEVERITY_SCORE.get(t["severity"], 0), t["service"]))

        # Build statistics
        by_severity: dict[str, int] = {}
        by_tactic: dict[str, int] = {}
        by_service: dict[str, int] = {}
        for t in threats:
            sev = t["severity"]
            by_severity[sev] = by_severity.get(sev, 0) + 1
            tac = t.get("tactic", "unknown")
            by_tactic[tac] = by_tactic.get(tac, 0) + 1
            svc = t["service"]
            by_service[svc] = by_service.get(svc, 0) + 1

        # Top attack paths across all services
        attack_paths = self._identify_attack_paths(services, threats)

        return {
            "metadata": {
                "project": project_name,
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "services_reviewed": services,
                "attack_framework": f"{self.attack_data['framework']} v{self.attack_data['version']}",
                "nist_framework": f"{self.nist_data['framework']} {self.nist_data['version']}",
                "filters": {
                    "severity": severity_filter,
                    "tactics": tactic_filter,
                    "threat_actors": actor_filter,
                },
            },
            "executive_summary": self._executive_summary(services, threats),
            "threats": threats,
            "attack_paths": attack_paths,
            "statistics": {
                "total_threats": len(threats),
                "by_severity": by_severity,
                "by_tactic": by_tactic,
                "by_service": by_service,
                "total_techniques": len(all_techniques),
                "total_nist_controls": len(all_nist_controls),
                "stride_coverage": len(stride_coverage),
                "unique_techniques": sorted(all_techniques),
                "applicable_nist_controls": sorted(all_nist_controls),
                "stride_categories_identified": sorted(stride_coverage),
            },
            "service_details": self._build_service_details(services, include_attack, include_nist),
        }

    def _analyze_service(
        self,
        svc_id: str,
        service: dict,
        severity_filter: Optional[list[str]],
        tactic_filter: Optional[list[str]],
        actor_filter: Optional[list[str]],
        include_attack: bool,
        include_nist: bool,
    ) -> list[dict]:
        """Generate threat entries for a single GCP service."""
        threats = []

        # Filter by threat actor first
        if actor_filter:
            matching_actors = [a for a in service.get("threat_actors", []) if a in actor_filter]
            if not matching_actors:
                return []
        else:
            matching_actors = service.get("threat_actors", [])

        # Process each ATT&CK technique mapped to this service
        for tech_id in service.get("mitre_techniques", []):
            technique = self.attack_data["techniques"].get(tech_id)
            if not technique:
                continue

            # Severity filter
            if severity_filter and technique["severity"] not in severity_filter:
                continue

            # Tactic filter
            tactic_name = self._extract_tactic_name(technique)
            if tactic_filter and tactic_name not in tactic_filter:
                continue

            stride_cat = TACTIC_TO_STRIDE.get(tactic_name, "Tampering")

            # Get relevant NIST controls
            nist_controls = []
            if include_nist:
                nist_controls = self._get_nist_controls(svc_id, tech_id)

            # Calculate composite risk score
            risk_score = self._calculate_risk(technique["severity"], technique["likelihood"])

            threat = {
                "id": f"THREAT-{svc_id.upper()}-{tech_id}",
                "service": svc_id,
                "service_name": service["name"],
                "tactic": tactic_name,
                "attack_techniques": [tech_id] if include_attack else [],
                "technique_name": technique["name"] if include_attack else None,
                "technique_description": technique["description"] if include_attack else None,
                "gcp_context": technique.get("gcp_context", "") if include_attack else None,
                "severity": technique["severity"],
                "likelihood": technique["likelihood"],
                "risk_score": risk_score,
                "stride_category": stride_cat,
                "threat_actors": matching_actors,
                "attack_surface": service.get("attack_surface", []),
                "mitigations": technique.get("mitigations", []) if include_attack else [],
                "gcp_security_controls": service.get("security_controls", []),
                "detections": technique.get("detections", []) if include_attack else [],
                "nist_controls": nist_controls,
                "compliance": service.get("compliance_requirements", []),
            }
            threats.append(threat)

        # Add attack-surface-derived STRIDE threats not covered by ATT&CK
        stride_threats = self._generate_stride_threats(svc_id, service, severity_filter, tactic_filter)
        threats.extend(stride_threats)

        return threats

    def _generate_stride_threats(
        self,
        svc_id: str,
        service: dict,
        severity_filter: Optional[list[str]],
        tactic_filter: Optional[list[str]],
    ) -> list[dict]:
        """Generate STRIDE-based threat entries for attack surface items."""
        stride_threats = []
        attack_surface = service.get("attack_surface", [])

        stride_categories = [
            {
                "category": "Information Disclosure",
                "tactic": "collection",
                "severity": "MEDIUM",
                "likelihood": "MEDIUM",
            },
            {
                "category": "Elevation of Privilege",
                "tactic": "privilege-escalation",
                "severity": "HIGH",
                "likelihood": "MEDIUM",
            },
            {
                "category": "Denial of Service",
                "tactic": "impact",
                "severity": "HIGH",
                "likelihood": "LOW",
            },
        ]

        for i, surface_item in enumerate(attack_surface[:3]):  # limit to top 3 per service
            stride_cat = stride_categories[i % len(stride_categories)]

            if severity_filter and stride_cat["severity"] not in severity_filter:
                continue
            if tactic_filter and stride_cat["tactic"] not in tactic_filter:
                continue

            risk_score = self._calculate_risk(stride_cat["severity"], stride_cat["likelihood"])

            stride_threats.append({
                "id": f"STRIDE-{svc_id.upper()}-{stride_cat['category'].replace(' ', '_').upper()}-{i}",
                "service": svc_id,
                "service_name": service["name"],
                "tactic": stride_cat["tactic"],
                "attack_techniques": [],
                "technique_name": f"STRIDE: {stride_cat['category']}",
                "technique_description": f"Threat derived from attack surface: {surface_item}",
                "gcp_context": surface_item,
                "severity": stride_cat["severity"],
                "likelihood": stride_cat["likelihood"],
                "risk_score": risk_score,
                "stride_category": stride_cat["category"],
                "threat_actors": service.get("threat_actors", []),
                "attack_surface": [surface_item],
                "mitigations": [],
                "gcp_security_controls": service.get("security_controls", []),
                "detections": [],
                "nist_controls": self._get_nist_controls_for_service(svc_id),
                "compliance": service.get("compliance_requirements", []),
            })

        return stride_threats

    def _extract_tactic_name(self, technique: dict) -> str:
        """Extract primary tactic key from technique tactic string."""
        tactic_str = technique.get("tactic", "").lower()
        # Map to our canonical tactic keys
        tactic_map = {
            "initial access": "initial-access",
            "execution": "execution",
            "persistence": "persistence",
            "privilege escalation": "privilege-escalation",
            "defense evasion": "defense-evasion",
            "credential access": "credential-access",
            "discovery": "discovery",
            "lateral movement": "lateral-movement",
            "collection": "collection",
            "command and control": "command-and-control",
            "exfiltration": "exfiltration",
            "impact": "impact",
        }
        for key, val in tactic_map.items():
            if key in tactic_str:
                return val
        return "unknown"

    def _get_nist_controls(self, svc_id: str, tech_id: str) -> list[str]:
        """Get NIST controls applicable to a service+technique combination."""
        controls = set()

        # From service mapping
        svc_controls = self.nist_data.get("gcp_service_control_mappings", {}).get(svc_id, [])
        controls.update(svc_controls)

        # From attack technique mitigation cross-reference
        for family_id, family in self.nist_data["control_families"].items():
            for ctrl_id, ctrl in family["controls"].items():
                if tech_id in ctrl.get("attack_mitigations", []):
                    controls.add(ctrl_id)

        return sorted(controls)

    def _get_nist_controls_for_service(self, svc_id: str) -> list[str]:
        """Get NIST controls for a service without technique context."""
        return self.nist_data.get("gcp_service_control_mappings", {}).get(svc_id, [])

    def _calculate_risk(self, severity: str, likelihood: str) -> int:
        """Calculate a simple risk score (1-12)."""
        sev_score = SEVERITY_SCORE.get(severity, 1)
        lik_score = LIKELIHOOD_SCORE.get(likelihood, 1)
        return sev_score * lik_score

    def _identify_attack_paths(self, services: list[str], threats: list[dict]) -> list[dict]:
        """Identify multi-step attack paths through the GCP architecture."""
        paths = []

        # Credential theft -> lateral movement path
        if "cloud-iam" in services or any(s in services for s in ["compute-engine", "gke"]):
            initial_threats = [
                t for t in threats
                if t["severity"] in ("CRITICAL", "HIGH")
                and t["tactic"] in ("initial-access", "credential-access")
            ]
            if initial_threats:
                storage_services = [s for s in services if s in ("cloud-storage", "bigquery", "cloud-sql")]
                if storage_services:
                    paths.append({
                        "name": "Credential Compromise to Data Exfiltration",
                        "description": "Attacker steals credentials (service account keys or OAuth tokens), uses them to enumerate resources, then exfiltrates sensitive data from storage services.",
                        "steps": [
                            "1. Initial Access via phishing or exposed credentials (T1078, T1552)",
                            "2. Cloud Infrastructure Discovery - enumerate GCP resources (T1580)",
                            "3. Cloud Storage discovery and access (T1619, T1530)",
                            "4. Data exfiltration to attacker-controlled account (T1537)",
                        ],
                        "services_involved": ["cloud-iam"] + [s for s in services if s in ("compute-engine", "gke")] + storage_services,
                        "severity": "CRITICAL",
                        "mitre_techniques": ["T1078", "T1552", "T1580", "T1619", "T1530", "T1537"],
                        "nist_controls": ["AC-2", "AC-3", "AC-6", "AU-12", "SC-28"],
                    })

        # Container escape path
        if "gke" in services:
            paths.append({
                "name": "Container Escape and Host Compromise",
                "description": "Attacker exploits a vulnerable or misconfigured container to escape to the underlying GKE node and access cluster-wide resources.",
                "steps": [
                    "1. Initial access via exploiting application vulnerability (T1190)",
                    "2. Execute commands inside container (T1609)",
                    "3. Container escape to host (T1611)",
                    "4. Access GKE node service account (T1552.007)",
                    "5. Escalate to cluster-admin via RBAC misconfiguration (T1098.006)",
                ],
                "services_involved": ["gke"],
                "severity": "CRITICAL",
                "mitre_techniques": ["T1190", "T1609", "T1611", "T1552.007", "T1098.006"],
                "nist_controls": ["AC-6", "CM-7", "RA-5", "SI-2", "SI-7"],
            })

        # Audit log suppression path
        if "cloud-logging" in services or "cloud-iam" in services:
            paths.append({
                "name": "Defense Evasion via Log Suppression",
                "description": "Attacker with elevated privileges disables or modifies audit logging to evade detection while performing malicious activities.",
                "steps": [
                    "1. Gain elevated IAM permissions (T1078, T1548)",
                    "2. Modify log sink configuration or disable Data Access logs (T1562.008)",
                    "3. Perform reconnaissance and data theft without audit trail (T1580, T1530)",
                    "4. Remove evidence by deleting log entries or sinks (T1070)",
                ],
                "services_involved": ["cloud-iam", "cloud-logging"] + [s for s in services if s in ("cloud-storage", "bigquery")],
                "severity": "HIGH",
                "mitre_techniques": ["T1078", "T1548", "T1562.008", "T1580", "T1530", "T1070"],
                "nist_controls": ["AU-2", "AU-9", "AU-12", "CA-7"],
            })

        # Supply chain attack path
        if any(s in services for s in ("artifact-registry", "gke", "cloud-run")):
            paths.append({
                "name": "Supply Chain Compromise via Malicious Container Image",
                "description": "Attacker injects malicious code into container image supply chain, which is then deployed into production GKE or Cloud Run environments.",
                "steps": [
                    "1. Compromise CI/CD pipeline or inject malicious dependency (T1195.002)",
                    "2. Push backdoored image to Artifact Registry (T1525)",
                    "3. Image deployed to GKE or Cloud Run (T1610)",
                    "4. Malicious code executes with service account permissions",
                    "5. Data exfiltration or cryptomining (T1537, T1496)",
                ],
                "services_involved": [s for s in services if s in ("artifact-registry", "gke", "cloud-run")],
                "severity": "CRITICAL",
                "mitre_techniques": ["T1195.002", "T1525", "T1610", "T1537", "T1496"],
                "nist_controls": ["SA-15", "SI-7", "RA-5", "CM-7"],
            })

        return paths

    def _executive_summary(self, services: list[str], threats: list[dict]) -> dict:
        """Generate executive summary of the threat model."""
        critical = sum(1 for t in threats if t["severity"] == "CRITICAL")
        high = sum(1 for t in threats if t["severity"] == "HIGH")
        medium = sum(1 for t in threats if t["severity"] == "MEDIUM")
        low = sum(1 for t in threats if t["severity"] == "LOW")

        overall_risk = "LOW"
        if critical > 0:
            overall_risk = "CRITICAL"
        elif high > 3:
            overall_risk = "HIGH"
        elif high > 0 or medium > 5:
            overall_risk = "MEDIUM"

        top_risks = sorted(
            [t for t in threats if t["severity"] in ("CRITICAL", "HIGH")],
            key=lambda t: -t["risk_score"],
        )[:5]

        key_findings = []
        if critical > 0:
            key_findings.append(
                f"{critical} CRITICAL severity threat(s) identified requiring immediate remediation."
            )
        if high > 0:
            key_findings.append(
                f"{high} HIGH severity threat(s) should be addressed as a priority."
            )

        # Check for common misconfiguration themes
        all_surface = []
        for svc_id in services:
            svc = self.gcp_data["services"].get(svc_id, {})
            all_surface.extend(svc.get("attack_surface", []))

        public_exposure = any("public" in s.lower() or "internet" in s.lower() for s in all_surface)
        if public_exposure:
            key_findings.append("Internet-exposed services identified - review firewall rules and access controls.")

        credential_risks = any(t["tactic"] == "credential-access" for t in threats)
        if credential_risks:
            key_findings.append("Credential theft vectors present - implement least-privilege and Secret Manager.")

        return {
            "overall_risk": overall_risk,
            "services_reviewed": len(services),
            "total_threats": len(threats),
            "critical_threats": critical,
            "high_threats": high,
            "medium_threats": medium,
            "low_threats": low,
            "key_findings": key_findings,
            "top_risks": [
                {
                    "id": t["id"],
                    "service": t["service_name"],
                    "threat": t["technique_name"],
                    "severity": t["severity"],
                    "risk_score": t["risk_score"],
                }
                for t in top_risks
            ],
            "recommended_priorities": self._prioritized_recommendations(threats),
        }

    def _prioritized_recommendations(self, threats: list[dict]) -> list[dict]:
        """Generate top 10 prioritized remediation recommendations."""
        recommendations = []
        seen_controls: set[str] = set()

        # Pull out high-priority NIST controls across all critical/high threats
        critical_high = [t for t in threats if t["severity"] in ("CRITICAL", "HIGH")]
        for threat in sorted(critical_high, key=lambda t: -t["risk_score"])[:20]:
            for ctrl in threat.get("nist_controls", [])[:3]:
                if ctrl not in seen_controls:
                    seen_controls.add(ctrl)
                    ctrl_detail = self._lookup_nist_control(ctrl)
                    if ctrl_detail:
                        recommendations.append({
                            "priority": len(recommendations) + 1,
                            "nist_control": ctrl,
                            "control_name": ctrl_detail.get("name", ""),
                            "gcp_action": ctrl_detail.get("gcp_implementation", ""),
                            "addresses_threat": threat["id"],
                        })
            if len(recommendations) >= 10:
                break

        return recommendations

    def _lookup_nist_control(self, ctrl_id: str) -> Optional[dict]:
        """Look up NIST control details by ID."""
        family_prefix = ctrl_id.split("-")[0]
        family = self.nist_data["control_families"].get(family_prefix, {})
        return family.get("controls", {}).get(ctrl_id)

    def _build_service_details(self, services: list[str], include_attack: bool, include_nist: bool) -> dict:
        """Build per-service detail sections."""
        details = {}
        for svc_id in services:
            svc = self.gcp_data["services"].get(svc_id)
            if not svc:
                continue
            detail = {
                "name": svc["name"],
                "category": svc["category"],
                "description": svc["description"],
                "attack_surface": svc["attack_surface"],
                "recommended_iam_roles": svc["iam_roles"],
                "security_controls": svc["security_controls"],
                "compliance_requirements": svc["compliance_requirements"],
            }
            if include_attack:
                detail["mitre_techniques"] = svc["mitre_techniques"]
            if include_nist:
                detail["nist_controls"] = self.nist_data.get(
                    "gcp_service_control_mappings", {}
                ).get(svc_id, [])
            details[svc_id] = detail
        return details
