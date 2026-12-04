# SecureShip — One-Click Pre-Deployment Security & Misconfiguration Scanner

> **Hackathon Problem N-CS_18 | Cybersecurity**  
> **Team:** LOTS OF LOGIC • **College:** KalaignarKarunanidhi Institute Of Technology
## Live Demo
🔗 **Try SecureShip Live:** [https://secureship.onrender.com](https://shipsafe-yo2t.onrender.com)
## Overview

**SecureShip** is a zero-config, one-click pre-deployment security scanner that runs **4 specialized engines in parallel** across repositories, ZIP bundles, local folders, and inline configurations—delivering a deterministic risk score, attack-surface blast radius map, step-by-step fix guidance, and 1-click automated hardening patches before code ships to production.

## 4 Parallel Scanning Modules

1. **Secret Scanner** (`backend/scanners/secret_scanner.py`) — Detects hardcoded AWS keys, GitHub PATs, Stripe keys, Google/OpenAI keys, Slack tokens, PEM private keys, database URIs with credentials, committed `.env` files, and high-entropy secrets.
2. **Cloud & IaC Checker** (`backend/scanners/iac_scanner.py`) — Flags public S3 buckets, disabled public-access blocks, `0.0.0.0/0` security group ingress, wildcard IAM policies (`Action: *`), unencrypted RDS/EBS, debug mode in production, permissive CORS, and weak TLS protocols.
3. **Docker / K8s Linter** (`backend/scanners/container_scanner.py`) — Catches `USER root` / missing non-root `USER`, `:latest` base image tags, baked-in `ENV` secrets, `curl | bash`, `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork`/`hostPID`, `/var/run/docker.sock` mounts, dangerous Linux capabilities, and missing K8s resource limits.
4. **Dependency CVE Check** (`backend/scanners/dependency_scanner.py`) — Audits `package.json`, `requirements.txt`, `go.mod`, and `pom.xml` against known CVEs (curated built-in advisory database + optional live OSV.dev enrichment).

## Quick Start

```powershell
cd "e:\Anti Gravity\secureship"
C:\Users\theva\AppData\Local\Python\pythoncore-3.15-64\python.exe run.py --open
```

Then open **http://127.0.0.1:8000** in your browser.(if url not work)

## Running Tests

```powershell
C:\Users\theva\AppData\Local\Python\pythoncore-3.15-64\python.exe -m unittest discover -s tests -v
```
