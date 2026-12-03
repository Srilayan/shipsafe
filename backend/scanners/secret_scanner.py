"""Secret Scanner: Detects hardcoded API keys, tokens, passwords, private keys, and exposed .env files."""

from __future__ import annotations

import math
import re
from typing import Any

from ..models import Finding, make_finding_id, mask_secret_text

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".env",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".tf", ".tfvars",
    ".sh", ".bash", ".zsh", ".ps1", ".rb", ".go", ".java", ".kt", ".php",
    ".cs", ".xml", ".properties", ".sql", ".md", ".txt", ".dockerfile",
}

IGNORED_DIRS = ("node_modules/", ".git/", "venv/", ".venv/", "__pycache__/", "dist/", "build/")

PLACEHOLDER_HINTS = (
    "example", "sample", "dummy", "placeholder", "your_", "your-", "changeme",
    "replace_me", "todo", "fixme", "test_key", "fake", "xxxx", "<your", "${",
)

SECRET_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "SEC-AWS-001",
        "title": "Hardcoded AWS Access Key ID",
        "severity": "CRITICAL",
        "cvss": 9.4,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16})\b"),
        "env_var": "AWS_ACCESS_KEY_ID",
        "exploit": "Attackers scrape public repos within seconds using automated bots and spin up unauthorized EC2/GPU instances or exfiltrate S3 buckets.",
    },
    {
        "rule_id": "SEC-AWS-002",
        "title": "Hardcoded AWS Secret Access Key",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"(?i)aws_?secret_?(?:access_?)?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{32,45})['\"]?"),
        "env_var": "AWS_SECRET_ACCESS_KEY",
        "exploit": "Combined with an Access Key ID, this grants full programmatic access to your AWS account IAM permissions.",
    },
    {
        "rule_id": "SEC-GH-001",
        "title": "Exposed GitHub Personal Access Token",
        "severity": "CRITICAL",
        "cvss": 9.3,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        "env_var": "GITHUB_TOKEN",
        "exploit": "Grants read/write access to private repositories, CI/CD secrets, and production release pipelines.",
    },
    {
        "rule_id": "SEC-STR-001",
        "title": "Exposed Stripe Live Secret Key",
        "severity": "CRITICAL",
        "cvss": 9.6,
        "cwe": "CWE-798",
        "owasp": "A02:2021 Cryptographic Failures",
        "pattern": re.compile(r"\b(sk_live_[A-Za-z0-9]{16,99}|rk_live_[A-Za-z0-9]{16,99})\b"),
        "env_var": "STRIPE_SECRET_KEY",
        "exploit": "Allows attackers to issue fraudulent refunds, steal customer payment metadata, or hijack payouts.",
    },
    {
        "rule_id": "SEC-GCP-001",
        "title": "Hardcoded Google / Firebase API Key",
        "severity": "HIGH",
        "cvss": 7.8,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "env_var": "GOOGLE_API_KEY",
        "exploit": "Unrestricted API keys let attackers exhaust cloud billing quotas or access enabled Firebase/Maps/Gemini APIs.",
    },
    {
        "rule_id": "SEC-AI-001",
        "title": "Exposed OpenAI / LLM API Key",
        "severity": "CRITICAL",
        "cvss": 8.9,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{24,120})\b"),
        "env_var": "OPENAI_API_KEY",
        "exploit": "Leaked LLM keys allow unauthorized inference abuse, exhausting API credits and accessing fine-tuned files.",
    },
    {
        "rule_id": "SEC-SLK-001",
        "title": "Exposed Slack Bot / Webhook Token",
        "severity": "HIGH",
        "cvss": 7.6,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,64}|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)\b"),
        "env_var": "SLACK_TOKEN",
        "exploit": "Attackers can exfiltrate private workspace channels or post social-engineering phishing messages to employees.",
    },
    {
        "rule_id": "SEC-KEY-001",
        "title": "Private Cryptographic / SSH Key Committed",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": "CWE-321",
        "owasp": "A02:2021 Cryptographic Failures",
        "pattern": re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        "env_var": "PRIVATE_KEY_PATH",
        "exploit": "Anyone with the private key can SSH into production servers, decrypt TLS traffic, or sign forged tokens.",
    },
    {
        "rule_id": "SEC-DB-001",
        "title": "Database Connection URI with Embedded Credentials",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[A-Za-z0-9_.\-]+:[^@\s'\"]{4,}@[^\s'\"]+)"),
        "env_var": "DATABASE_URL",
        "exploit": "Exposes live database username, password, and host, enabling direct data theft or ransomware.",
    },
    {
        "rule_id": "SEC-JWT-001",
        "title": "Hardcoded JWT Signing Secret",
        "severity": "HIGH",
        "cvss": 8.4,
        "cwe": "CWE-798",
        "owasp": "A02:2021 Cryptographic Failures",
        "pattern": re.compile(r"(?i)\b(?:jwt_?secret|token_?secret|signing_?key)\s*[:=]\s*['\"]([^'\"]{6,})['\"]"),
        "env_var": "JWT_SECRET",
        "exploit": "Attackers who know the signing secret can mint valid administrator JWTs for any user account.",
    },
    {
        "rule_id": "SEC-GEN-001",
        "title": "Hardcoded Password or API Secret Assignment",
        "severity": "HIGH",
        "cvss": 7.9,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification & Authentication Failures",
        "pattern": re.compile(
            r"(?i)\b(?:db_?pass(?:word)?|admin_?pass(?:word)?|api_?secret|client_?secret|secret_?key|auth_?token)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
        ),
        "env_var": "APP_SECRET",
        "exploit": "Credentials committed to source history remain recoverable forever even after future commits.",
    },
]

HIGH_ENTROPY_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*)\s*[:=]\s*['\"]?([A-Za-z0-9+/=_\-]{20,})['\"]?"
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_placeholder(val: str, line_text: str) -> bool:
    low = val.lower()
    line_low = line_text.lower()
    if any(h in low for h in PLACEHOLDER_HINTS):
        return True
    if any(ref in line_low for ref in ("process.env.", "os.environ", "os.getenv(", "env::var", "viper.")):
        return True
    if val.startswith("$") or val.startswith("{{"):
        return True
    return False


def _is_scannable(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    if any(norm.startswith(d) or f"/{d}" in norm for d in IGNORED_DIRS):
        return False
    base = norm.rsplit("/", 1)[-1]
    if base.startswith(".env") and base != ".env.example":
        return True
    if base in ("dockerfile", "makefile", "jenkinsfile"):
        return True
    dot = base.rfind(".")
    return dot != -1 and base[dot:] in TEXT_EXTENSIONS


def _build_env_replacement(file_path: str, env_var: str, line_text: str) -> str:
    ext = file_path.lower().rsplit(".", 1)[-1] if "." in file_path else ""
    if ext == "py":
        lhs = line_text.split("=", 1)[0].strip() if "=" in line_text else "SECRET_VALUE"
        return f'{lhs} = os.environ["{env_var}"]'
    if ext in ("js", "ts", "jsx", "tsx", "mjs", "cjs"):
        lhs = line_text.split("=", 1)[0].strip() if "=" in line_text else "const secretValue"
        return f"{lhs} = process.env.{env_var};"
    if ext in ("yml", "yaml"):
        key = line_text.split(":", 1)[0].strip() if ":" in line_text else env_var.lower()
        return f"{key}: ${{{env_var}}}"
    if ext == "tf":
        key = line_text.split("=", 1)[0].strip() if "=" in line_text else "secret_value"
        return f"{key} = var.{env_var.lower()}"
    return f"{env_var}=${{{env_var}}}"


def scan_secrets(files: dict[str, str]) -> list[Finding]:
    """Scan all text/config files for exposed credentials, private keys, and committed .env files."""
    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, str]] = set()

    gitignore_content = files.get(".gitignore", "")
    env_ignored = ".env" in gitignore_content

    for file_path, content in files.items():
        if not _is_scannable(file_path):
            continue

        base = file_path.replace("\\", "/").rsplit("/", 1)[-1]
        if base == ".env" and not env_ignored:
            findings.append(
                Finding(
                    id=make_finding_id("SEC-ENV-001", file_path, 1),
                    module="secrets",
                    rule_id="SEC-ENV-001",
                    title="Committed .env File Missing from .gitignore",
                    severity="HIGH",
                    cvss=8.2,
                    cwe="CWE-538",
                    owasp="A05:2021 Security Misconfiguration",
                    file=file_path,
                    line=1,
                    snippet=content.splitlines()[0][:120] if content.splitlines() else ".env present in archive",
                    masked_snippet=".env file tracked in deployment bundle",
                    description="A live .env file containing environment secrets is included without a .gitignore exclusion.",
                    exploit_scenario="Pushing .env to Git or shipping it in a container image exposes every API key and DB password.",
                    remediation_steps=[
                        "Add `.env` and `.env.*` (except `.env.example`) to `.gitignore`.",
                        "Replace `.env` in source control with a sanitized `.env.example` template.",
                        "Rotate all secrets that were previously stored in this `.env` file.",
                    ],
                    before_code="# .gitignore missing .env\n# .env tracked with live credentials",
                    after_code="# .gitignore\n.env\n.env.local\n.env.*.local\n!.env.example",
                    auto_fixable=True,
                    fix_action={"type": "create_gitignore_env", "file": file_path},
                )
            )

        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("#!"):
                continue

            matched_on_line = False
            for rule in SECRET_RULES:
                match = rule["pattern"].search(line)
                if not match:
                    continue
                secret_val = match.group(1) if match.groups() else match.group(0)
                if _is_placeholder(secret_val, line):
                    continue

                dedup = (file_path, idx, rule["rule_id"])
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                matched_on_line = True

                masked_val = mask_secret_text(secret_val)
                masked_line = line.replace(secret_val, masked_val)
                after_line = _build_env_replacement(file_path, rule["env_var"], line)

                findings.append(
                    Finding(
                        id=make_finding_id(rule["rule_id"], file_path, idx, secret_val[:6]),
                        module="secrets",
                        rule_id=rule["rule_id"],
                        title=rule["title"],
                        severity=rule["severity"],
                        cvss=rule["cvss"],
                        cwe=rule["cwe"],
                        owasp=rule["owasp"],
                        file=file_path,
                        line=idx,
                        snippet=line.strip()[:200],
                        masked_snippet=masked_line.strip()[:200],
                        description=f"Detected {rule['title'].lower()} in `{file_path}` at line {idx}.",
                        exploit_scenario=rule["exploit"],
                        remediation_steps=[
                            f"Revoke and rotate the exposed `{rule['env_var']}` immediately in your provider console.",
                            f"Move the secret out of `{file_path}` into an environment variable (`{rule['env_var']}`) or secret manager (AWS Secrets Manager / Vault / GitHub Secrets).",
                            "Purge the secret from Git commit history if already pushed (`git filter-repo`).",
                        ],
                        before_code=masked_line.strip(),
                        after_code=after_line,
                        auto_fixable=(not file_path.endswith(".env")),
                        fix_action={
                            "type": "replace_secret_with_env",
                            "file": file_path,
                            "line": idx,
                            "secret": secret_val,
                            "env_var": rule["env_var"],
                            "replacement": after_line,
                        },
                    )
                )

            if not matched_on_line:
                ent_match = HIGH_ENTROPY_ASSIGNMENT.search(line)
                if ent_match:
                    var_name, candidate = ent_match.group(1), ent_match.group(2)
                    if not _is_placeholder(candidate, line) and _shannon_entropy(candidate) >= 3.6:
                        dedup = (file_path, idx, "SEC-ENT-001")
                        if dedup not in seen_keys:
                            seen_keys.add(dedup)
                            masked_val = mask_secret_text(candidate)
                            masked_line = line.replace(candidate, masked_val)
                            env_name = var_name.upper()
                            after_line = _build_env_replacement(file_path, env_name, line)
                            findings.append(
                                Finding(
                                    id=make_finding_id("SEC-ENT-001", file_path, idx, var_name),
                                    module="secrets",
                                    rule_id="SEC-ENT-001",
                                    title=f"High-Entropy Secret Detected ({var_name})",
                                    severity="HIGH",
                                    cvss=7.7,
                                    cwe="CWE-798",
                                    owasp="A07:2021 Identification & Authentication Failures",
                                    file=file_path,
                                    line=idx,
                                    snippet=line.strip()[:200],
                                    masked_snippet=masked_line.strip()[:200],
                                    description=f"Variable `{var_name}` holds a high-entropy credential string (Shannon entropy {_shannon_entropy(candidate):.2f} bits/char).",
                                    exploit_scenario="Unknown custom API keys and signing tokens can be harvested from build artifacts or public repositories.",
                                    remediation_steps=[
                                        f"Rotate `{var_name}` and inject it via environment variables or CI/CD secrets.",
                                        "Verify `.env.example` contains only empty or dummy placeholders.",
                                    ],
                                    before_code=masked_line.strip(),
                                    after_code=after_line,
                                    auto_fixable=(not file_path.endswith(".env")),
                                    fix_action={
                                        "type": "replace_secret_with_env",
                                        "file": file_path,
                                        "line": idx,
                                        "secret": candidate,
                                        "env_var": env_name,
                                        "replacement": after_line,
                                    },
                                )
                            )

    return findings
