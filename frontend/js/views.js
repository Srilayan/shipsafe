/**
 * View renderers for SecureShip:
 * Findings Explorer, Remediation Diff Drawer, Hotspots, CI/CD Gate, and History Ledger.
 */

window.SecureShipViews = (function () {
  const esc = window.SecureShipViz.esc;

  const MODULE_META = {
    secrets: { icon: "🔑", label: "Secret Scanner" },
    iac: { icon: "☁️", label: "Cloud & IaC" },
    container: { icon: "🐳", label: "Docker / K8s" },
    dependencies: { icon: "🛡️", label: "Dependency CVE" },
  };

  function renderSeverityStrip(container, summary, activeSeverity, onToggleSev) {
    const counts = summary.severity_counts || {};
    const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    container.innerHTML = levels
      .map(
        (sev) => `
        <div class="sev-tile sev-${sev} ${activeSeverity === sev ? "active" : ""}" data-sev="${sev}">
          <div class="sev-num">${counts[sev] ?? 0}</div>
          <div class="sev-lbl">${sev}</div>
        </div>
      `
      )
      .join("");

    container.querySelectorAll(".sev-tile").forEach((el) => {
      el.addEventListener("click", () => {
        const sev = el.getAttribute("data-sev");
        onToggleSev(activeSeverity === sev ? null : sev);
      });
    });
  }

  function renderModuleHealth(container, scan, onSelectModule) {
    const scores = scan.summary.module_scores || {};
    const counts = scan.summary.module_counts || {};
    const telemetryMap = {};
    (scan.module_telemetry || []).forEach((t) => {
      telemetryMap[t.module] = t;
    });

    container.innerHTML = Object.keys(MODULE_META)
      .map((mod) => {
        const meta = MODULE_META[mod];
        const sc = scores[mod] ?? 100;
        const cnt = counts[mod] ?? 0;
        const ms = telemetryMap[mod]?.duration_ms ?? 1;
        const color = sc >= 85 ? "#10b981" : sc >= 60 ? "#f59e0b" : "#f43f5e";
        return `
          <div class="mod-health-card" data-mod="${mod}">
            <div class="mod-health-top">
              <span>${meta.icon} ${esc(meta.label)}</span>
              <span style="color:${color}">${sc}%</span>
            </div>
            <div class="mod-bar"><div class="mod-bar-fill" style="width:${sc}%; background:${color}"></div></div>
            <div class="mod-health-sub">${cnt} issue(s) • ${ms} ms</div>
          </div>
        `;
      })
      .join("");

    container.querySelectorAll(".mod-health-card").forEach((el) => {
      el.addEventListener("click", () => onSelectModule(el.getAttribute("data-mod")));
    });
  }

  function renderFindingsList(container, findings, selectedId, onSelect) {
    if (!findings.length) {
      container.innerHTML = `
        <div class="glass-card" style="padding:36px; text-align:center;">
          <h3 style="margin:0 0 6px; color:#6ee7b7;">Zero vulnerabilities match this filter</h3>
          <p class="muted-text" style="margin:0;">All checked rules passed cleanly for the current selection.</p>
        </div>
      `;
      return;
    }

    container.innerHTML = findings
      .map((f) => {
        const meta = MODULE_META[f.module] || { icon: "⚡", label: f.module };
        const selectedClass = f.id === selectedId ? "selected" : "";
        const fixTag = f.auto_fixable
          ? `<span class="meta-tag" style="color:#5eead4;border-color:rgba(20,184,166,0.4);">Auto-Fixable</span>`
          : "";
        return `
          <article class="finding-card ${selectedClass}" data-id="${esc(f.id)}">
            <div class="finding-top">
              <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
                <span class="sev-pill ${esc(f.severity)}">${esc(f.severity)}</span>
                <span class="meta-tag">${meta.icon} ${esc(f.rule_id)}</span>
                ${fixTag}
              </div>
              <span class="muted-text">CVSS ${Number(f.cvss || 0).toFixed(1)}</span>
            </div>
            <div class="finding-title">${esc(f.title)}</div>
            <div class="finding-loc">${esc(f.file)}:${f.line}</div>
          </article>
        `;
      })
      .join("");

    container.querySelectorAll(".finding-card").forEach((card) => {
      card.addEventListener("click", () => onSelect(card.getAttribute("data-id")));
    });
  }

  function renderRemediationDrawer(container, finding, revealSecrets, onCopy, onApplySingle) {
    if (!finding) {
      container.innerHTML = `<div class="drawer-empty">Select any finding on the left to inspect exploit impact, step-by-step fix, and code diff.</div>`;
      return;
    }

    const codeShown = revealSecrets ? finding.snippet : (finding.masked_snippet || finding.snippet);
    const stepsHtml = (finding.remediation_steps || [])
      .map((step) => `<li>${esc(step)}</li>`)
      .join("");

    const singleFixBtn = finding.auto_fixable
      ? `<button class="btn btn-teal btn-sm" id="applySingleFixBtn">✨ Apply This Fix &amp; Re-Scan</button>`
      : "";

    container.innerHTML = `
      <div class="drawer-head">
        <div>
          <span class="sev-pill ${esc(finding.severity)}">${esc(finding.severity)} • CVSS ${Number(finding.cvss || 0).toFixed(1)}</span>
          <h3>${esc(finding.title)}</h3>
          <div class="finding-loc">${esc(finding.file)} (Line ${finding.line})</div>
        </div>
        ${singleFixBtn}
      </div>

      <div class="drawer-tags">
        <span class="meta-tag">Rule: ${esc(finding.rule_id)}</span>
        ${finding.cwe ? `<span class="meta-tag">${esc(finding.cwe)}</span>` : ""}
        ${finding.owasp ? `<span class="meta-tag">${esc(finding.owasp)}</span>` : ""}
        ${finding.cve_id ? `<span class="meta-tag" style="color:#fda4af;">${esc(finding.cve_id)}</span>` : ""}
      </div>

      <div class="drawer-section">
        <h4>Detected Code / Config</h4>
        <div class="diff-pane">
          <pre><code>${esc(codeShown)}</code></pre>
        </div>
      </div>

      <div class="drawer-section">
        <h4>Why It Matters (Exploit Scenario)</h4>
        <div class="exploit-box">${esc(finding.description)} ${esc(finding.exploit_scenario)}</div>
      </div>

      <div class="drawer-section">
        <h4>Step-by-Step Remediation</h4>
        <ol class="steps-list">${stepsHtml}</ol>
      </div>

      <div class="drawer-section">
        <h4>Before / After Patch</h4>
        <div class="diff-grid">
          <div class="diff-pane before">
            <div class="diff-pane-head"><span>− Vulnerable</span></div>
            <pre><code>${esc(revealSecrets ? (finding.snippet || finding.before_code) : finding.before_code)}</code></pre>
          </div>
          <div class="diff-pane after">
            <div class="diff-pane-head">
              <span>+ Secure Fix</span>
              <button class="btn btn-ghost btn-sm" id="copyAfterCodeBtn">Copy Fix</button>
            </div>
            <pre><code>${esc(finding.after_code)}</code></pre>
          </div>
        </div>
      </div>
    `;

    const copyBtn = container.querySelector("#copyAfterCodeBtn");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => onCopy(finding.after_code));
    }
    const fixBtn = container.querySelector("#applySingleFixBtn");
    if (fixBtn) {
      fixBtn.addEventListener("click", () => onApplySingle(finding.id));
    }
  }

  function renderHotspots(container, hotspots, onPickFile) {
    if (!hotspots || !hotspots.length) {
      container.innerHTML = `<p class="muted-text">No file hotspots detected.</p>`;
      return;
    }
    container.innerHTML = hotspots
      .map(
        (h) => `
        <div class="hotspot-card" data-file="${esc(h.file)}">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
            <span class="sev-pill ${esc(h.highest_severity)}">${esc(h.highest_severity)}</span>
            <span class="muted-text">${h.count} issue(s)</span>
          </div>
          <div class="finding-loc" style="color:#f1f5f9; margin-bottom:4px;">${esc(h.file)}</div>
          <div class="muted-text">Engines: ${esc((h.modules || []).join(", "))}</div>
        </div>
      `
      )
      .join("");

    container.querySelectorAll(".hotspot-card").forEach((el) => {
      el.addEventListener("click", () => onPickFile(el.getAttribute("data-file")));
    });
  }

  function renderCicdSnippets(threshold) {
    const gh = `name: SecureShip Pre-Deployment Gate
on: [push, pull_request]

jobs:
  secureship-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Package Repo for Audit
        run: git archive -o deploy-bundle.zip HEAD

      - name: Run SecureShip 4-Engine Gate
        run: |
          RESPONSE=$(curl -sS -F "file=@deploy-bundle.zip" \\
            -F "gate_threshold=${threshold}" \\
            http://127.0.0.1:8000/api/scan/zip)
          GATE=$(echo "$RESPONSE" | jq -r '.summary.gate_status')
          SCORE=$(echo "$RESPONSE" | jq -r '.summary.score')
          echo "SecureShip Score: $SCORE/100 | Gate: $GATE"
          if [ "$GATE" = "BLOCKED" ]; then
            echo "::error::Deployment blocked by SecureShip policy!"
            exit 1
          fi`;

    const cli = `#!/usr/bin/env bash
# Pre-push / local CI gate check against running SecureShip server
set -euo pipefail
zip -qr /tmp/secureship-bundle.zip . -x ".git/*" "node_modules/*"
RESULT=$(curl -sS -F "file=@/tmp/secureship-bundle.zip" \\
  -F "gate_threshold=${threshold}" \\
  http://127.0.0.1:8000/api/scan/zip)

python3 -c '
import json, sys
data = json.loads(sys.argv[1])
s = data["summary"]
print(f"Score: {s[\"score\"]}/100 ({s[\"grade\"]}) | Gate: {s[\"gate_status\"]}")
if s["gate_status"] == "BLOCKED":
    print("BLOCKED:", s["gate_reason"])
    sys.exit(1)
' "$RESULT"`;

    return { gh, cli };
  }

  function renderHistory(container, scans, onLoad, onDelete) {
    if (!scans || !scans.length) {
      container.innerHTML = `<div class="drawer-empty">No scans recorded yet. Launch an audit to build your security ledger.</div>`;
      return;
    }

    const rows = scans
      .map(
        (s) => `
        <tr>
          <td>
            <strong>${esc(s.project_name)}</strong>
            ${s.parent_scan_id ? `<div class="muted-text" style="font-size:0.72rem;">Patched from ${esc(s.parent_scan_id)}</div>` : ""}
          </td>
          <td><span class="meta-tag">${esc(s.source_type)}</span></td>
          <td><strong>${s.score}/100</strong> (${esc(s.grade)})</td>
          <td><span class="gate-stamp ${esc(s.gate_status)}" style="font-size:0.7rem; padding:3px 9px;">${esc(s.gate_status.replace(/_/g, " "))}</span></td>
          <td>${s.total_findings}</td>
          <td class="muted-text">${s.duration_ms} ms</td>
          <td style="display:flex; gap:6px;">
            <button class="btn btn-teal btn-sm hist-open" data-id="${esc(s.scan_id)}">Open</button>
            <button class="btn btn-ghost btn-sm hist-del" data-id="${esc(s.scan_id)}">✕</button>
          </td>
        </tr>
      `
      )
      .join("");

    container.innerHTML = `
      <div style="overflow-x:auto;">
        <table class="history-table">
          <thead>
            <tr>
              <th>Project</th>
              <th>Source</th>
              <th>Score</th>
              <th>Gate Status</th>
              <th>Findings</th>
              <th>Speed</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;

    container.querySelectorAll(".hist-open").forEach((btn) => {
      btn.addEventListener("click", () => onLoad(btn.getAttribute("data-id")));
    });
    container.querySelectorAll(".hist-del").forEach((btn) => {
      btn.addEventListener("click", () => onDelete(btn.getAttribute("data-id")));
    });
  }

  return {
    renderSeverityStrip,
    renderModuleHealth,
    renderFindingsList,
    renderRemediationDrawer,
    renderHotspots,
    renderCicdSnippets,
    renderHistory,
  };
})();
