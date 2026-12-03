"""Cloud & IaC Checker: Audits Terraform, CloudFormation, Nginx, and app deployment configs."""

from __future__ import annotations

import re

from ..models import Finding, make_finding_id

IAC_EXTENSIONS = (".tf", ".tfvars", ".yaml", ".yml", ".json", ".conf")


def _find_line(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, str] | None:
    for idx, line in enumerate(lines, start=1):
        if pattern.search(line):
            return idx, line.strip()
    return None


def scan_iac(files: dict[str, str]) -> list[Finding]:
    """Scan Terraform, CloudFormation, and server/app configs for cloud misconfigurations."""
    findings: list[Finding] = []

    for file_path, content in files.items():
        norm = file_path.replace("\\", "/").lower()
        lines = content.splitlines()

        # 1. Terraform & CloudFormation checks
        if norm.endswith((".tf", ".tfvars", ".yaml", ".yml", ".json")):
            # Public S3 bucket ACL
            s3_acl = _find_line(
                lines,
                re.compile(r"""(?i)(?:acl\s*=\s*["']public-read(?:-write)?["']|AccessControl\s*:\s*["']?PublicRead(?:Write)?["']?)"""),
            )
            if s3_acl:
                line_no, snippet = s3_acl
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-S3-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-S3-001",
                        title="Public Cloud Storage Bucket (S3 public-read / public-read-write)",
                        severity="CRITICAL",
                        cvss=9.1,
                        cwe="CWE-284",
                        owasp="A01:2021 Broken Access Control",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="Cloud storage bucket grants public read/write access to the entire internet.",
                        exploit_scenario="Attackers enumerate public S3 buckets to dump user uploads, backups, or overwrite hosted assets.",
                        remediation_steps=[
                            "Set bucket ACL to `private`.",
                            "Enable `aws_s3_bucket_public_access_block` with all 4 block flags set to `true`.",
                            "Serve assets through CloudFront Origin Access Control (OAC) instead of public bucket ACLs.",
                        ],
                        before_code='acl = "public-read"',
                        after_code='acl = "private"\n\nresource "aws_s3_bucket_public_access_block" "block" {\n  bucket                  = aws_s3_bucket.this.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}',
                        auto_fixable=norm.endswith(".tf"),
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r'acl\s*=\s*["\']public-read(?:-write)?["\']', "replacement": 'acl = "private"'},
                    )
                )

            # S3 Public Access Block explicitly disabled
            pab_false = _find_line(
                lines,
                re.compile(r"(?i)(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false"),
            )
            if pab_false:
                line_no, snippet = pab_false
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-S3-002", file_path, line_no),
                        module="iac",
                        rule_id="IAC-S3-002",
                        title="S3 Public Access Block Disabled",
                        severity="HIGH",
                        cvss=8.2,
                        cwe="CWE-284",
                        owasp="A01:2021 Broken Access Control",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="One or more S3 Public Access Block protections are explicitly set to `false`.",
                        exploit_scenario="A subsequent bucket policy mistake immediately exposes private objects publicly.",
                        remediation_steps=[
                            "Set `block_public_acls`, `block_public_policy`, `ignore_public_acls`, and `restrict_public_buckets` to `true`.",
                        ],
                        before_code=snippet,
                        after_code=re.sub(r"=\s*false", "= true", snippet),
                        auto_fixable=norm.endswith(".tf"),
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r"(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false", "replacement": r"\1 = true"},
                    )
                )

            # Open 0.0.0.0/0 CIDR ingress (non-HTTP/S or full ingress)
            for idx, line in enumerate(lines, start=1):
                if "0.0.0.0/0" in line or "::/0" in line:
                    ctx_start = max(0, idx - 8)
                    ctx_end = min(len(lines), idx + 8)
                    window = "\n".join(lines[ctx_start:ctx_end]).lower()
                    # Check if this is ingress and NOT purely public web 80/443
                    is_egress = "egress" in window and "ingress" not in window
                    is_web_only = ("from_port = 443" in window or "from_port   = 443" in window or "from_port = 80" in window) and ("to_port = 443" in window or "to_port = 80" in window)
                    if not is_egress and not is_web_only:
                        sensitive_port = any(p in window for p in ("22", "3389", "5432", "3306", "27017", "6379", "from_port = 0", "from_port   = 0"))
                        sev = "CRITICAL" if sensitive_port else "HIGH"
                        findings.append(
                            Finding(
                                id=make_finding_id("IAC-NET-001", file_path, idx),
                                module="iac",
                                rule_id="IAC-NET-001",
                                title="Security Group / Firewall Open to the Entire Internet (0.0.0.0/0)",
                                severity=sev,
                                cvss=9.0 if sensitive_port else 7.5,
                                cwe="CWE-284",
                                owasp="A05:2021 Security Misconfiguration",
                                file=file_path,
                                line=idx,
                                snippet=line.strip(),
                                masked_snippet=line.strip(),
                                description="Inbound firewall rule permits traffic from `0.0.0.0/0` (any IP worldwide) on sensitive or broad port ranges.",
                                exploit_scenario="Automated internet scanners probe SSH (22), RDP (3389), or database ports (5432/3306/27017) for brute-force or unauthenticated access.",
                                remediation_steps=[
                                    "Restrict `cidr_blocks` to your VPN/bastion static CIDR (e.g. `10.0.0.0/8` or `203.0.113.10/32`).",
                                    "Use AWS SSM Session Manager or Tailscale instead of exposing port 22/3389 publicly.",
                                ],
                                before_code='cidr_blocks = ["0.0.0.0/0"]',
                                after_code='cidr_blocks = [var.trusted_admin_cidr]  # e.g. "10.20.0.0/16"',
                                auto_fixable=False,
                            )
                        )
                        break

            # Wildcard IAM permissions
            iam_star = _find_line(
                lines,
                re.compile(r"""(?i)(?:"Action"\s*[:=]\s*"\*"|actions\s*[:=]\s*\[\s*"\*"\s*\]|\bAction\s*[:=]\s*['"]?\*['"]?)"""),
            )
            if iam_star:
                line_no, snippet = iam_star
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-IAM-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-IAM-001",
                        title="Over-Permissive Wildcard IAM Policy (`Action: *`)",
                        severity="CRITICAL",
                        cvss=9.2,
                        cwe="CWE-269",
                        owasp="A01:2021 Broken Access Control",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="IAM policy grants `*` (all actions), violating the Principle of Least Privilege.",
                        exploit_scenario="If a single microservice credential is compromised, attackers gain full cloud admin privileges to delete backups or create backdoor IAM users.",
                        remediation_steps=[
                            "Replace `Action: \"*\"` with the exact service actions required (e.g. `s3:GetObject`, `s3:PutObject`).",
                            "Scope `Resource` ARNs to specific buckets/tables instead of `*`.",
                        ],
                        before_code='Action   = "*"\nResource = "*"',
                        after_code='Action   = ["s3:GetObject", "s3:PutObject"]\nResource = ["arn:aws:s3:::app-assets-prod/*"]',
                        auto_fixable=False,
                    )
                )

            # Unencrypted RDS / EBS / Storage
            unenc = _find_line(
                lines,
                re.compile(r"(?i)(storage_encrypted|encrypted|enable_https_traffic_only)\s*=\s*false"),
            )
            if unenc:
                line_no, snippet = unenc
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-ENC-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-ENC-001",
                        title="Encryption Disabled on Cloud Storage / Database Resource",
                        severity="HIGH",
                        cvss=7.4,
                        cwe="CWE-311",
                        owasp="A02:2021 Cryptographic Failures",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="Cloud database, volume, or transport encryption flag is explicitly set to `false`.",
                        exploit_scenario="Snapshots or stolen volume replicas expose unencrypted customer PII, violating SOC2/GDPR/PCI-DSS.",
                        remediation_steps=[
                            "Enable encryption at rest (`storage_encrypted = true` / `encrypted = true`) using KMS-managed keys.",
                        ],
                        before_code=snippet,
                        after_code=re.sub(r"=\s*false", "= true", snippet),
                        auto_fixable=norm.endswith(".tf"),
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r"(storage_encrypted|encrypted|enable_https_traffic_only)\s*=\s*false", "replacement": r"\1 = true"},
                    )
                )

            # Publicly accessible RDS
            rds_pub = _find_line(lines, re.compile(r"(?i)publicly_accessible\s*=\s*true"))
            if rds_pub:
                line_no, snippet = rds_pub
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-DB-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-DB-001",
                        title="Cloud Database Exposed Publicly (`publicly_accessible = true`)",
                        severity="CRITICAL",
                        cvss=9.0,
                        cwe="CWE-284",
                        owasp="A05:2021 Security Misconfiguration",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="Managed database instance is assigned a public IP endpoint.",
                        exploit_scenario="Exposes database engine directly to internet credential stuffing and zero-day DB exploits.",
                        remediation_steps=[
                            "Set `publicly_accessible = false` and place the database inside private VPC subnets.",
                        ],
                        before_code="publicly_accessible = true",
                        after_code="publicly_accessible = false",
                        auto_fixable=norm.endswith(".tf"),
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r"publicly_accessible\s*=\s*true", "replacement": "publicly_accessible = false"},
                    )
                )

        # 2. Application / Web Server Misconfigurations (Flask/Django/Express/Nginx)
        if norm.endswith((".py", ".js", ".ts", ".conf", ".json", ".yml", ".yaml")):
            debug_hit = _find_line(
                lines,
                re.compile(r"(?i)(?:DEBUG\s*=\s*True|app\.run\([^\)]*debug\s*=\s*True|\"debug\"\s*:\s*true)"),
            )
            if debug_hit:
                line_no, snippet = debug_hit
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-APP-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-APP-001",
                        title="Production Debug Mode Enabled",
                        severity="HIGH",
                        cvss=8.1,
                        cwe="CWE-489",
                        owasp="A05:2021 Security Misconfiguration",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="Debug mode is hardcoded to `True`, exposing interactive stack traces or Werkzeug console.",
                        exploit_scenario="An exception page leaks environment variables, internal file paths, or enables remote code execution via debug console.",
                        remediation_steps=[
                            "Disable debug mode in production (`DEBUG = os.getenv('DEBUG', 'False') == 'True'`).",
                            "Run behind a production WSGI/ASGI server (gunicorn/uvicorn) rather than Flask's built-in dev server.",
                        ],
                        before_code=snippet,
                        after_code=re.sub(r"(?i)debug\s*=\s*true", "debug=False", snippet),
                        auto_fixable=norm.endswith(".py"),
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r"debug\s*=\s*True", "replacement": "debug=False"},
                    )
                )

            cors_hit = _find_line(
                lines,
                re.compile(r"""(?i)(?:Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|CORS_ALLOW_ALL_ORIGINS\s*=\s*True)"""),
            )
            if cors_hit:
                line_no, snippet = cors_hit
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-CORS-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-CORS-001",
                        title="Permissive Wildcard CORS Policy (`*`)",
                        severity="MEDIUM",
                        cvss=6.5,
                        cwe="CWE-942",
                        owasp="A05:2021 Security Misconfiguration",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="Wildcard CORS allows any external website to issue cross-origin API requests.",
                        exploit_scenario="Malicious sites visited by authenticated users can probe internal APIs or exfiltrate responses.",
                        remediation_steps=[
                            "Restrict CORS origins to an explicit allowlist of trusted frontend domains.",
                            "Never combine `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.",
                        ],
                        before_code=snippet,
                        after_code='origin: ["https://app.yourdomain.com"]',
                        auto_fixable=False,
                    )
                )

            tls_hit = _find_line(lines, re.compile(r"(?i)ssl_protocols\s+[^;]*(?:TLSv1(?:\.0)?\b|TLSv1\.1\b|SSLv3)"))
            if tls_hit:
                line_no, snippet = tls_hit
                findings.append(
                    Finding(
                        id=make_finding_id("IAC-TLS-001", file_path, line_no),
                        module="iac",
                        rule_id="IAC-TLS-001",
                        title="Deprecated Weak TLS Protocol Enabled (TLS 1.0 / 1.1)",
                        severity="HIGH",
                        cvss=7.4,
                        cwe="CWE-326",
                        owasp="A02:2021 Cryptographic Failures",
                        file=file_path,
                        line=line_no,
                        snippet=snippet,
                        masked_snippet=snippet,
                        description="Server configuration permits legacy TLS 1.0/1.1 or SSLv3 protocols.",
                        exploit_scenario="Susceptible to downgrade and padding-oracle attacks such as BEAST and POODLE.",
                        remediation_steps=[
                            "Restrict `ssl_protocols` to `TLSv1.2 TLSv1.3;`.",
                        ],
                        before_code=snippet,
                        after_code="ssl_protocols TLSv1.2 TLSv1.3;",
                        auto_fixable=True,
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r"ssl_protocols\s+[^;]+;", "replacement": "ssl_protocols TLSv1.2 TLSv1.3;"},
                    )
                )

    return findings
