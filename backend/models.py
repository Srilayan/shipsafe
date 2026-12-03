"""Data models, severity scoring, and export formatters for SecureShip."""

from __future__ import annotations

import hashlib
import math
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 5,
    "LOW": 2,
}

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

MODULE_LABELS: dict[str, str] = {
    "secrets": "Secret Scanner",
    "iac": "Cloud & IaC Checker",
    "container": "Docker / K8s Linter",
    "dependencies": "Dependency CVE Check",
}


def make_finding_id(rule_id: str, file_path: str, line: int, extra: str = "") -> str:
    """Create a deterministic short ID for a finding."""
    digest = hashlib.sha1(f"{rule_id}:{file_path}:{line}:{extra}".encode("utf-8")).hexdigest()
    return f"SS-{digest[:8].upper()}"


def mask_secret_text(text: str) -> str:
    """Mask sensitive token substrings while preserving enough context to locate them."""
    if not text:
        return text
    if len(text) <= 8:
        return text[:2] + "*" * max(2, len(text) - 2)
    return f"{text[:4]}{'*' * min(12, len(text) - 8)}{text[-4:]}"


@dataclass
class Finding:
    id: str
    module: str
    rule_id: str
    title: str
    severity: str
    file: str
    line: int
    snippet: str
    description: str
    exploit_scenario: str
    remediation_steps: list[str]
    before_code: str
    after_code: str
    cwe: str = ""
    owasp: str = ""
    cvss: float = 0.0
    end_line: int | None = None
    masked_snippet: str = ""
    auto_fixable: bool = False
    fix_action: dict[str, Any] | None = None
    cve_id: str = ""
    package_name: str = ""
    installed_version: str = ""
    fixed_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_security_score(findings: list[Finding], gate_threshold: int = 75) -> dict[str, Any]:
    """Compute a deterministic 0-100 Security Score, grade, and CI Ship Gate decision."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    module_penalties = {"secrets": 0.0, "iac": 0.0, "container": 0.0, "dependencies": 0.0}
    module_counts = {"secrets": 0, "iac": 0, "container": 0, "dependencies": 0}

    # Diminishing marginal penalty per repeated rule prevents a single noisy loop from zeroing out unfairly,
    # while critical secrets/RCE CVEs still strongly block shipment.
    rule_hits: dict[str, int] = {}
    total_penalty = 0.0

    for item in findings:
        sev = item.severity if item.severity in SEVERITY_WEIGHTS else "LOW"
        counts[sev] += 1
        module_counts[item.module] = module_counts.get(item.module, 0) + 1

        hit_n = rule_hits.get(item.rule_id, 0)
        rule_hits[item.rule_id] = hit_n + 1
        decay = 1.0 if hit_n == 0 else (0.55 if hit_n == 1 else 0.3)
        penalty = SEVERITY_WEIGHTS[sev] * decay
        total_penalty += penalty
        module_penalties[item.module] = module_penalties.get(item.module, 0.0) + penalty

    # Smooth asymptotic curve prevents multi-flaw repos from flatlining at 0
    # while ensuring every resolved issue measurably improves the security score.
    score = max(1 if findings else 0, min(100, round(100.0 * math.exp(-total_penalty / 95.0)))) if findings else 100

    if score >= 90 and counts["CRITICAL"] == 0:
        grade = "A"
    elif score >= 80 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    if counts["CRITICAL"] > 0 or score < gate_threshold:
        gate_status = "BLOCKED"
        if counts["CRITICAL"] > 0:
            gate_reason = (
                f"Blocked: {counts['CRITICAL']} critical finding(s) must be resolved before deployment."
            )
        else:
            gate_reason = (
                f"Blocked: Security score {score}/100 is below CI gate threshold ({gate_threshold})."
            )
    elif counts["HIGH"] > 0 or score < 88:
        gate_status = "REVIEW_REQUIRED"
        gate_reason = (
            f"Caution: Score {score}/100 passes minimum threshold ({gate_threshold}), "
            f"but {counts['HIGH']} high-severity issue(s) should be reviewed."
        )
    else:
        gate_status = "READY_TO_SHIP"
        gate_reason = "Passed all pre-deployment security gates. Safe to ship to production."

    module_scores = {
        mod: (max(5, min(100, round(100.0 * math.exp(-pen / 65.0)))) if pen > 0 else 100)
        for mod, pen in module_penalties.items()
    }

    return {
        "score": score,
        "grade": grade,
        "gate_status": gate_status,
        "gate_reason": gate_reason,
        "gate_threshold": gate_threshold,
        "severity_counts": counts,
        "total_findings": len(findings),
        "module_counts": module_counts,
        "module_scores": module_scores,
        "auto_fixable_count": sum(1 for f in findings if f.auto_fixable),
    }


def findings_to_sarif(scan_result: dict[str, Any]) -> dict[str, Any]:
    """Convert a SecureShip scan result into standard SARIF 2.1.0 for GitHub Code Scanning."""
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scan_result.get("findings", []):
        rule_id = f["rule_id"]
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {
                    "text": "\n".join(f.get("remediation_steps", [])),
                },
                "properties": {
                    "tags": ["security", f["module"], f.get("cwe", "")],
                    "security-severity": str(f.get("cvss") or 7.5),
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": sev_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f.get("line") or 1))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureShip",
                        "informationUri": "https://secureship.local",
                        "version": "2.0.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
                "properties": {
                    "scanId": scan_result.get("scan_id"),
                    "securityScore": scan_result.get("summary", {}).get("score"),
                    "gateStatus": scan_result.get("summary", {}).get("gate_status"),
                    "generatedAt": datetime.now(timezone.utc).isoformat(),
                },
            }
        ],
    }
