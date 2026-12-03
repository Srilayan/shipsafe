"""Dependency CVE Checker: Parses package manifests and identifies known vulnerable versions."""

from __future__ import annotations

import json
import re
from typing import Any

from ..cve_db import BUILTIN_CVES, query_osv_live, version_lt
from ..models import Finding, make_finding_id


def _parse_package_json(file_path: str, content: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    try:
        data = json.loads(content)
    except ValueError:
        return deps

    lines = content.splitlines()
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, ver_spec in block.items():
            if not isinstance(ver_spec, str):
                continue
            line_no = 1
            for idx, l in enumerate(lines, start=1):
                if f'"{pkg_name}"' in l:
                    line_no = idx
                    break
            deps.append(
                {
                    "ecosystem": "npm",
                    "name": pkg_name,
                    "version": ver_spec.strip(),
                    "file": file_path,
                    "line": line_no,
                    "snippet": f'"{pkg_name}": "{ver_spec}"',
                }
            )
    return deps


def _parse_requirements_txt(file_path: str, content: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    req_pat = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:==|<=|~=|<|>=)\s*([0-9][A-Za-z0-9_.\-]*)")
    for idx, line in enumerate(content.splitlines(), start=1):
        clean = line.split("#", 1)[0].strip()
        if not clean or clean.startswith("-"):
            continue
        m = req_pat.match(clean)
        if m:
            deps.append(
                {
                    "ecosystem": "PyPI",
                    "name": m.group(1),
                    "version": m.group(2),
                    "file": file_path,
                    "line": idx,
                    "snippet": clean,
                }
            )
    return deps


def _parse_go_mod(file_path: str, content: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    pat = re.compile(r"^\s*([a-zA-Z0-9.\-_/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)")
    for idx, line in enumerate(content.splitlines(), start=1):
        m = pat.match(line.strip().lstrip("require "))
        if m:
            deps.append(
                {
                    "ecosystem": "Go",
                    "name": m.group(1),
                    "version": m.group(2),
                    "file": file_path,
                    "line": idx,
                    "snippet": line.strip(),
                }
            )
    return deps


def _parse_pom_xml(file_path: str, content: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    dep_blocks = re.finditer(
        r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>",
        content,
        re.DOTALL,
    )
    for m in dep_blocks:
        group_id, artifact_id, ver = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        line_no = content[: m.start()].count("\n") + 1
        deps.append(
            {
                "ecosystem": "Maven",
                "name": f"{group_id}:{artifact_id}",
                "version": ver,
                "file": file_path,
                "line": line_no,
                "snippet": f"{group_id}:{artifact_id}@{ver}",
            }
        )
    return deps


def scan_dependencies(files: dict[str, str], use_live_osv: bool = True) -> list[Finding]:
    """Scan dependency manifests for outdated libraries with known CVEs."""
    parsed_deps: list[dict[str, Any]] = []

    for file_path, content in files.items():
        base = file_path.replace("\\", "/").lower().rsplit("/", 1)[-1]
        if base == "package.json":
            parsed_deps.extend(_parse_package_json(file_path, content))
        elif base in ("requirements.txt", "requirements-prod.txt", "requirements-dev.txt"):
            parsed_deps.extend(_parse_requirements_txt(file_path, content))
        elif base == "go.mod":
            parsed_deps.extend(_parse_go_mod(file_path, content))
        elif base == "pom.xml":
            parsed_deps.extend(_parse_pom_xml(file_path, content))

    findings: list[Finding] = []
    matched_keys: set[tuple[str, str, str]] = set()

    for dep in parsed_deps:
        eco = dep["ecosystem"]
        name_low = dep["name"].lower()
        ver = dep["version"]
        advisories = BUILTIN_CVES.get(eco, {}).get(name_low, [])

        for adv in advisories:
            if version_lt(ver, adv["lt"]):
                matched_keys.add((eco, name_low, adv["cve_id"]))
                pkg = dep["name"]
                fixed = adv["fixed"]
                file_path = dep["file"]

                if eco == "npm":
                    after_code = f'"{pkg}": "^{fixed}"'
                    upgrade_cmd = f"npm install {pkg}@{fixed}"
                    fix_action = {
                        "type": "bump_npm_dep",
                        "file": file_path,
                        "package": pkg,
                        "fixed_version": f"^{fixed}",
                    }
                elif eco == "PyPI":
                    after_code = f"{pkg}=={fixed}"
                    upgrade_cmd = f"pip install --upgrade {pkg}=={fixed}"
                    fix_action = {
                        "type": "bump_pypi_dep",
                        "file": file_path,
                        "package": pkg,
                        "fixed_version": fixed,
                    }
                else:
                    after_code = f"{pkg} {fixed}"
                    upgrade_cmd = f"Upgrade {pkg} to {fixed}"
                    fix_action = None

                findings.append(
                    Finding(
                        id=make_finding_id(f"DEP-{adv['cve_id']}", file_path, dep["line"], pkg),
                        module="dependencies",
                        rule_id=f"DEP-{adv['cve_id']}",
                        title=f"{adv['title']} ({pkg} {ver})",
                        severity=adv["severity"],
                        cvss=adv["cvss"],
                        cwe=adv["cwe"],
                        owasp="A06:2021 Vulnerable & Outdated Components",
                        file=file_path,
                        line=dep["line"],
                        snippet=dep["snippet"],
                        masked_snippet=dep["snippet"],
                        description=f"{adv['description']} Installed `{pkg}` version `{ver}` is below patched version `{fixed}`.",
                        exploit_scenario=adv["exploit"],
                        remediation_steps=[
                            f"Upgrade `{pkg}` from `{ver}` to `{fixed}` or newer.",
                            f"Run `{upgrade_cmd}` and regenerate your lockfile.",
                            "Re-run test suite to verify backward compatibility.",
                        ],
                        before_code=dep["snippet"],
                        after_code=after_code,
                        auto_fixable=(fix_action is not None),
                        fix_action=fix_action,
                        cve_id=adv["cve_id"],
                        package_name=pkg,
                        installed_version=ver,
                        fixed_version=fixed,
                    )
                )

    # Optional fast OSV.dev live check for packages not already flagged by built-in advisories
    if use_live_osv and parsed_deps:
        osv_hits = query_osv_live(parsed_deps, timeout=2.5)
        for dep in parsed_deps:
            key = (dep["ecosystem"], dep["name"].lower())
            for osv in osv_hits.get(key, []):
                cve_id = osv["cve_id"]
                if (dep["ecosystem"], dep["name"].lower(), cve_id) in matched_keys:
                    continue
                if any(f.package_name.lower() == dep["name"].lower() and f.file == dep["file"] for f in findings):
                    continue
                findings.append(
                    Finding(
                        id=make_finding_id(f"DEP-{cve_id}", dep["file"], dep["line"], dep["name"]),
                        module="dependencies",
                        rule_id=f"DEP-{cve_id}",
                        title=f"OSV Advisory {cve_id} in {dep['name']} ({dep['version']})",
                        severity="HIGH",
                        cvss=7.5,
                        cwe="CWE-1104",
                        owasp="A06:2021 Vulnerable & Outdated Components",
                        file=dep["file"],
                        line=dep["line"],
                        snippet=dep["snippet"],
                        masked_snippet=dep["snippet"],
                        description=f"Live OSV.dev advisory `{cve_id}` affects `{dep['name']}` version `{dep['version']}`.",
                        exploit_scenario="Publicly disclosed vulnerability can be targeted using automated exploit kits against production endpoints.",
                        remediation_steps=[
                            f"Upgrade `{dep['name']}` to the latest patched release.",
                            f"Inspect advisory details at https://osv.dev/vulnerability/{cve_id}.",
                        ],
                        before_code=dep["snippet"],
                        after_code=f"Upgrade {dep['name']} to latest patched release",
                        auto_fixable=False,
                        cve_id=cve_id,
                        package_name=dep["name"],
                        installed_version=dep["version"],
                    )
                )

    return findings
