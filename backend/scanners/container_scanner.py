"""Docker & Kubernetes Linter: Catches root containers, privileged pods, host mounts, and unsafe images."""

from __future__ import annotations

import re

from ..models import Finding, make_finding_id


def _is_dockerfile(path: str) -> bool:
    base = path.replace("\\", "/").lower().rsplit("/", 1)[-1]
    return base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile")


def _is_k8s_or_compose(path: str, content: str) -> bool:
    low = path.replace("\\", "/").lower()
    if not low.endswith((".yml", ".yaml")):
        return False
    return (
        "kind:" in content
        or "apiversion:" in content.lower()
        or "services:" in content.lower()
    )


def scan_containers(files: dict[str, str]) -> list[Finding]:
    """Audit Dockerfiles, Docker Compose, and Kubernetes manifests for runtime/container risks."""
    findings: list[Finding] = []

    for file_path, content in files.items():
        lines = content.splitlines()

        if _is_dockerfile(file_path):
            findings.extend(_scan_dockerfile(file_path, lines))
        elif _is_k8s_or_compose(file_path, content):
            findings.extend(_scan_k8s_compose(file_path, content, lines))

    return findings


def _scan_dockerfile(file_path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    has_non_root_user = False
    last_from_line = 1

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()

        if upper.startswith("FROM "):
            last_from_line = idx
            image_ref = stripped.split()[1] if len(stripped.split()) > 1 else ""
            # Ignore scratch
            if image_ref.lower() != "scratch" and ":" not in image_ref or image_ref.endswith(":latest"):
                findings.append(
                    Finding(
                        id=make_finding_id("CNT-DKR-002", file_path, idx),
                        module="container",
                        rule_id="CNT-DKR-002",
                        title="Unpinned or `:latest` Container Base Image Tag",
                        severity="MEDIUM",
                        cvss=5.9,
                        cwe="CWE-1104",
                        owasp="A06:2021 Vulnerable & Outdated Components",
                        file=file_path,
                        line=idx,
                        snippet=stripped,
                        masked_snippet=stripped,
                        description=f"Base image `{image_ref}` uses `:latest` or omits an explicit version/digest.",
                        exploit_scenario="Upstream tag updates can silently introduce breaking changes, vulnerable OS packages, or supply-chain regressions.",
                        remediation_steps=[
                            "Pin the base image to a specific slim/alpine version or SHA256 digest (e.g., `node:20.17.0-alpine`).",
                        ],
                        before_code=stripped,
                        after_code=re.sub(r":latest\b", ":20.17.0-alpine", stripped) if ":latest" in stripped else f"{stripped}-alpine",
                        auto_fixable=(":latest" in stripped),
                        fix_action={"type": "regex_replace", "file": file_path, "pattern": r":latest\b", "replacement": ":3.12-slim" if "python" in stripped.lower() else ":20-alpine"},
                    )
                )

        if upper.startswith("USER "):
            user_val = stripped.split(None, 1)[1].strip().lower()
            if user_val in ("root", "0", "0:0"):
                findings.append(
                    Finding(
                        id=make_finding_id("CNT-DKR-001", file_path, idx),
                        module="container",
                        rule_id="CNT-DKR-001",
                        title="Container Explicitly Configured to Run as `root`",
                        severity="HIGH",
                        cvss=8.0,
                        cwe="CWE-250",
                        owasp="A05:2021 Security Misconfiguration",
                        file=file_path,
                        line=idx,
                        snippet=stripped,
                        masked_snippet=stripped,
                        description="Dockerfile sets `USER root`, granting full container root privileges.",
                        exploit_scenario="If an attacker achieves RCE inside the app, running as root simplifies container breakout and host filesystem tampering.",
                        remediation_steps=[
                            "Create a dedicated unprivileged system user and switch to it before `CMD`/`ENTRYPOINT`.",
                        ],
                        before_code="USER root",
                        after_code="RUN addgroup -S appgroup && adduser -S appuser -G appgroup\nUSER appuser",
                        auto_fixable=True,
                        fix_action={"type": "dockerfile_non_root", "file": file_path, "line": idx},
                    )
                )
            else:
                has_non_root_user = True

        # Secrets in ENV or ARG
        if upper.startswith(("ENV ", "ARG ")):
            if re.search(r"(?i)(PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_KEY)\s*[=\s]\s*['\"]?[A-Za-z0-9_\-/+=]{6,}", stripped):
                findings.append(
                    Finding(
                        id=make_finding_id("CNT-DKR-003", file_path, idx),
                        module="container",
                        rule_id="CNT-DKR-003",
                        title="Secret Baked Into Dockerfile `ENV` / `ARG` Layer",
                        severity="CRITICAL",
                        cvss=9.0,
                        cwe="CWE-798",
                        owasp="A07:2021 Identification & Authentication Failures",
                        file=file_path,
                        line=idx,
                        snippet=stripped,
                        masked_snippet=re.sub(r"([= ]\s*)([^\s]{4})[^\s]*", r"\1\2********", stripped),
                        description="Secrets set via `ENV` or `ARG` are permanently persisted inside image layer history (`docker history`).",
                        exploit_scenario="Anyone who pulls the container image can extract the credentials with `docker inspect` or `docker history`.",
                        remediation_steps=[
                            "Remove hardcoded secrets from `Dockerfile`.",
                            "Inject secrets at runtime via orchestrator secrets (`kubectl secret`, ECS Secrets, or `--mount=type=secret` during build).",
                        ],
                        before_code=stripped,
                        after_code="# Pass at runtime via --env-file or Kubernetes Secret",
                        auto_fixable=False,
                    )
                )

        # Remote curl/wget pipe to shell
        if re.search(r"(?i)(curl|wget)\s+[^|]+\|\s*(sh|bash|zsh)", stripped):
            findings.append(
                Finding(
                    id=make_finding_id("CNT-DKR-004", file_path, idx),
                    module="container",
                    rule_id="CNT-DKR-004",
                    title="Unverified Remote Script Piped to Shell (`curl | bash`)",
                    severity="HIGH",
                    cvss=7.8,
                    cwe="CWE-829",
                    owasp="A08:2021 Software & Data Integrity Failures",
                    file=file_path,
                    line=idx,
                    snippet=stripped,
                    masked_snippet=stripped,
                    description="Downloading and executing an unverified remote script without checksum verification.",
                    exploit_scenario="A compromised upstream CDN or MITM serves malicious commands directly into your container build.",
                    remediation_steps=[
                        "Download the artifact, verify its SHA-256 checksum (`sha256sum -c`), and then execute or install via OS package manager.",
                    ],
                    before_code=stripped,
                    after_code="RUN curl -fsSLO https://example.com/install.sh && echo '<SHA256>  install.sh' | sha256sum -c - && sh install.sh",
                    auto_fixable=False,
                )
            )

    if not has_non_root_user and lines:
        findings.append(
            Finding(
                id=make_finding_id("CNT-DKR-005", file_path, last_from_line),
                module="container",
                rule_id="CNT-DKR-005",
                title="Dockerfile Missing Non-Root `USER` Directive",
                severity="HIGH",
                cvss=7.6,
                cwe="CWE-250",
                owasp="A05:2021 Security Misconfiguration",
                file=file_path,
                line=last_from_line,
                snippet=lines[last_from_line - 1].strip(),
                masked_snippet=lines[last_from_line - 1].strip(),
                description="No non-root `USER` instruction is declared, so the container runs as UID 0 (`root`) by default.",
                exploit_scenario="Application vulnerabilities inside the container execute with root privileges inside the namespace.",
                remediation_steps=[
                    "Add a non-root user (`USER 10001` or `adduser -S appuser && USER appuser`) before `CMD`.",
                ],
                before_code="CMD [\"node\", \"server.js\"]",
                after_code="RUN useradd -m -u 10001 appuser || adduser -D -u 10001 appuser\nUSER 10001\nCMD [\"node\", \"server.js\"]",
                auto_fixable=True,
                fix_action={"type": "dockerfile_add_non_root", "file": file_path},
            )
        )

    return findings


def _scan_k8s_compose(file_path: str, content: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []

    patterns = [
        (
            "CNT-K8S-001",
            re.compile(r"(?i)privileged\s*:\s*true"),
            "Privileged Container Mode Enabled (`privileged: true`)",
            "CRITICAL",
            9.3,
            "CWE-250",
            "Privileged containers disable Linux isolation and gain direct access to all host kernel devices.",
            "Attackers escaping the app immediately own the entire Kubernetes worker node and neighboring pods.",
            ["Remove `privileged: true` or set `privileged: false` in `securityContext`."],
            "privileged: true",
            "privileged: false\nallowPrivilegeEscalation: false",
            True,
            r"privileged\s*:\s*true",
            "privileged: false",
        ),
        (
            "CNT-K8S-002",
            re.compile(r"(?i)allowPrivilegeEscalation\s*:\s*true"),
            "Container Allows Privilege Escalation",
            "HIGH",
            8.1,
            "CWE-269",
            "`allowPrivilegeEscalation: true` permits setuid binaries or capabilities to elevate process privileges.",
            "Local privilege escalation bugs inside the container succeed instead of being blocked by the kernel.",
            ["Set `allowPrivilegeEscalation: false` under `securityContext`."],
            "allowPrivilegeEscalation: true",
            "allowPrivilegeEscalation: false",
            True,
            r"allowPrivilegeEscalation\s*:\s*true",
            "allowPrivilegeEscalation: false",
        ),
        (
            "CNT-K8S-003",
            re.compile(r"(?i)(?:hostNetwork|hostPID|hostIPC)\s*:\s*true"),
            "Host Namespace Shared (`hostNetwork` / `hostPID` / `hostIPC`)",
            "HIGH",
            8.4,
            "CWE-668",
            "Sharing host network/PID namespaces bypasses pod network policies and lets the container inspect host processes.",
            "Compromised pods can sniff traffic of other workloads or read secrets from `/proc` on the node.",
            ["Set `hostNetwork: false`, `hostPID: false`, and `hostIPC: false`."],
            "hostNetwork: true",
            "hostNetwork: false",
            True,
            r"(hostNetwork|hostPID|hostIPC)\s*:\s*true",
            r"\1: false",
        ),
        (
            "CNT-K8S-004",
            re.compile(r"(?i)/var/run/docker\.sock"),
            "Docker Socket Mounted Inside Container (`/var/run/docker.sock`)",
            "CRITICAL",
            9.6,
            "CWE-250",
            "Mounting the host Docker daemon socket gives the container full root control over the host.",
            "Any process in the container can spawn a privileged host container (`docker run -v /:/host`) in one command.",
            ["Remove the `/var/run/docker.sock` volume mount; use rootless BuildKit/Kaniko for image builds."],
            "- /var/run/docker.sock:/var/run/docker.sock",
            "# Removed unsafe docker.sock mount; use rootless buildkit/kaniko",
            False,
            "",
            "",
        ),
        (
            "CNT-K8S-005",
            re.compile(r"(?i)runAsUser\s*:\s*0\b"),
            "Kubernetes Pod Configured to Run as Root (`runAsUser: 0`)",
            "HIGH",
            7.8,
            "CWE-250",
            "Pod `securityContext` explicitly sets `runAsUser: 0` (root UID).",
            "Increases blast radius during container RCE or volume permission bypass.",
            ["Set `runAsNonRoot: true` and `runAsUser: 10001`."],
            "runAsUser: 0",
            "runAsNonRoot: true\nrunAsUser: 10001",
            True,
            r"runAsUser\s*:\s*0\b",
            "runAsNonRoot: true\n            runAsUser: 10001",
        ),
        (
            "CNT-K8S-006",
            re.compile(r"(?i)\b(?:SYS_ADMIN|NET_ADMIN|ALL)\b"),
            "Dangerous Linux Kernel Capability Granted (`SYS_ADMIN` / `ALL`)",
            "CRITICAL",
            9.0,
            "CWE-250",
            "Granting `CAP_SYS_ADMIN` or `ALL` capabilities approximates full root container escape powers.",
            "Attackers can mount host filesystems or manipulate kernel namespaces.",
            ["Drop all capabilities (`drop: [ALL]`) and add only minimal required capabilities."],
            "capabilities:\n  add: [SYS_ADMIN]",
            "capabilities:\n  drop: [ALL]",
            False,
            "",
            "",
        ),
    ]

    for idx, line in enumerate(lines, start=1):
        for (
            rule_id,
            regex,
            title,
            sev,
            cvss,
            cwe,
            desc,
            exploit,
            steps,
            before_c,
            after_c,
            autofix,
            pat_str,
            rep_str,
        ) in patterns:
            if regex.search(line):
                findings.append(
                    Finding(
                        id=make_finding_id(rule_id, file_path, idx),
                        module="container",
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        cvss=cvss,
                        cwe=cwe,
                        owasp="A05:2021 Security Misconfiguration",
                        file=file_path,
                        line=idx,
                        snippet=line.strip(),
                        masked_snippet=line.strip(),
                        description=desc,
                        exploit_scenario=exploit,
                        remediation_steps=steps,
                        before_code=line.strip() if before_c == line.strip() else before_c,
                        after_code=after_c,
                        auto_fixable=autofix,
                        fix_action=(
                            {"type": "regex_replace", "file": file_path, "pattern": pat_str, "replacement": rep_str}
                            if autofix
                            else None
                        ),
                    )
                )

    # Check K8s Deployment/Pod missing resource limits
    if "kind:" in content and re.search(r"kind:\s*(Deployment|Pod|StatefulSet|DaemonSet)", content):
        if "limits:" not in content:
            line_no = 1
            for idx, l in enumerate(lines, start=1):
                if l.strip().startswith("kind:"):
                    line_no = idx
                    break
            findings.append(
                Finding(
                    id=make_finding_id("CNT-K8S-007", file_path, line_no),
                    module="container",
                    rule_id="CNT-K8S-007",
                    title="Kubernetes Workload Missing CPU / Memory Resource Limits",
                    severity="MEDIUM",
                    cvss=5.5,
                    cwe="CWE-770",
                    owasp="A05:2021 Security Misconfiguration",
                    file=file_path,
                    line=line_no,
                    snippet=lines[line_no - 1].strip(),
                    masked_snippet=lines[line_no - 1].strip(),
                    description="Container lacks `resources.limits`, permitting unbounded memory/CPU exhaustion.",
                    exploit_scenario="A memory leak or DoS payload crashes the entire Kubernetes node (noisy neighbor outage).",
                    remediation_steps=[
                        "Define `resources.requests` and `resources.limits` for CPU and memory.",
                    ],
                    before_code="containers:\n  - name: app\n    image: app:1.0.0",
                    after_code="containers:\n  - name: app\n    image: app:1.0.0\n    resources:\n      requests:\n        cpu: 100m\n        memory: 128Mi\n      limits:\n        cpu: 500m\n        memory: 512Mi",
                    auto_fixable=False,
                )
            )

    return findings
