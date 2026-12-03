/**
 * SecureShip Mission Control SPA Controller
 */
(function () {
  const { renderScoreGauge, renderTopology, esc } = window.SecureShipViz;
  const {
    renderSeverityStrip,
    renderModuleHealth,
    renderFindingsList,
    renderRemediationDrawer,
    renderHotspots,
    renderCicdSnippets,
    renderHistory,
  } = window.SecureShipViews;

  const SNIPPET_PRESETS = {
    dockerfile: {
      filename: "Dockerfile",
      code: `FROM node:latest\nWORKDIR /app\nCOPY . .\nRUN curl -sSL https://get.example.dev/agent.sh | bash\nENV JWT_SECRET=super-secret-baked-in-layer-99182\nUSER root\nCMD ["node", "server.js"]`,
    },
    terraform: {
      filename: "infra/main.tf",
      code: `resource "aws_s3_bucket" "uploads" {\n  bucket = "app-user-uploads"\n  acl    = "public-read"\n}\n\nresource "aws_security_group" "ssh" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n\nresource "aws_db_instance" "db" {\n  storage_encrypted   = false\n  publicly_accessible = true\n}`,
    },
    secrets: {
      filename: "src/config.js",
      code: `const STRIPE_KEY = "sk_live_51N9xDemoKeyFixture9928374651abcXYZ";\nconst AWS_KEY = "AKIA9XDEMOKEY7654321";\nconst DB_URL = "postgres://admin:ProdSecret!99@db.prod.local:5432/app";\nconst JWT_SECRET = "dev-hardcoded-signing-key";`,
    },
    k8s: {
      filename: "k8s/deployment.yaml",
      code: `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api-server\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: api\n          image: myorg/api:latest\n          securityContext:\n            privileged: true\n            allowPrivilegeEscalation: true\n            runAsUser: 0\n          volumeMounts:\n            - mountPath: /var/run/docker.sock\n              name: docker-sock`,
    },
    pkg: {
      filename: "package.json",
      code: `{\n  "name": "payment-api",\n  "version": "1.0.0",\n  "dependencies": {\n    "express": "4.17.1",\n    "lodash": "4.17.15",\n    "jsonwebtoken": "8.5.1",\n    "minimist": "1.2.5"\n  }\n}`,
    },
  };

  const state = {
    currentScan: null,
    previousScanBeforeFix: null,
    activeModuleFilter: "all",
    activeSeverityFilter: null,
    searchQuery: "",
    selectedFindingId: null,
    revealSecrets: false,
    gateThreshold: 75,
    activeEventSource: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function toast(msg, isError = false) {
    const box = $("#toastContainer");
    const el = document.createElement("div");
    el.className = `toast ${isError ? "error" : ""}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function switchView(viewName) {
    $$(".view").forEach((v) => v.classList.remove("active"));
    $$(".nav-pill").forEach((b) => b.classList.remove("active"));
    const target = $(`#view-${viewName}`);
    if (target) target.classList.add("active");
    const navBtn = $(`.nav-pill[data-view="${viewName}"]`);
    if (navBtn) navBtn.classList.add("active");

    if (viewName === "topology") {
      renderTopology($("#topologyCanvasWrap"), state.currentScan, (mod) => {
        state.activeModuleFilter = mod;
        syncModuleFilterPills();
        switchView("results");
        renderExplorer();
      });
      renderHotspots($("#hotspotGrid"), state.currentScan?.hotspots || [], (file) => {
        state.searchQuery = file;
        $("#findingSearchInput").value = file;
        switchView("results");
        renderExplorer();
      });
    } else if (viewName === "history") {
      loadHistory();
    } else if (viewName === "cicd") {
      updateCicdCode();
    }
  }

  function syncModuleFilterPills() {
    $$("#moduleFilterPills .filter-pill").forEach((p) => {
      p.classList.toggle("active", p.getAttribute("data-module") === state.activeModuleFilter);
    });
  }

  function updateCicdCode() {
    const { gh, cli } = renderCicdSnippets(state.gateThreshold);
    $("#ghActionCode").textContent = gh;
    $("#cliGateCode").textContent = cli;
    $("#ciThresholdBadge").innerHTML = `Gate Policy: Score &ge; ${state.gateThreshold} &amp; 0 Critical`;
  }

  // --- TELEMETRY & STREAMING ---
  function resetTelemetryDeck(projectLabel) {
    const deck = $("#telemetryDeck");
    deck.classList.remove("hidden");
    $("#telemetryProjectName").textContent = `Auditing: ${projectLabel}`;
    $("#telemetrySub").textContent = "Running 4 security modules in parallel...";
    $("#telemetryBadge").textContent = "SCANNING";
    const spinner = deck.querySelector(".radar-spinner");
    spinner.classList.remove("done");

    $$("#engineChannels .channel-card").forEach((c) => {
      c.classList.remove("running", "done");
      c.querySelector(".ch-status").textContent = "Queued";
    });
  }

  function startSseScan(scanId, projectLabel, triggerRequestFn) {
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }

    resetTelemetryDeck(projectLabel);
    const es = new EventSource(`/api/scan/${encodeURIComponent(scanId)}/events`);
    state.activeEventSource = es;

    es.addEventListener("module_started", (e) => {
      const d = JSON.parse(e.data);
      const card = $(`#engineChannels .channel-card[data-module="${d.module}"]`);
      if (card && !card.classList.contains("done")) {
        card.classList.add("running");
        card.querySelector(".ch-status").textContent = "Scanning...";
      }
    });

    es.addEventListener("module_completed", (e) => {
      const d = JSON.parse(e.data);
      const card = $(`#engineChannels .channel-card[data-module="${d.module}"]`);
      if (card) {
        card.classList.remove("running");
        card.classList.add("done");
        card.querySelector(".ch-status").textContent = `${d.findings_count} hit(s) • ${d.duration_ms}ms`;
      }
    });

    es.addEventListener("scan_completed", async () => {
      es.close();
      state.activeEventSource = null;
      $("#telemetryBadge").textContent = "COMPLETED";
      $("#telemetryDeck .radar-spinner").classList.add("done");
      try {
        const res = await fetch(`/api/scan/${encodeURIComponent(scanId)}`);
        const data = await res.json();
        loadScanIntoDashboard(data);
        loadHistory();
        switchView("results");
      } catch (err) {
        toast("Failed to fetch completed scan result.", true);
      }
    });

    es.addEventListener("scan_error", (e) => {
      es.close();
      state.activeEventSource = null;
      const d = JSON.parse(e.data || "{}");
      $("#telemetryBadge").textContent = "FAILED";
      toast(d.error || "Scan failed.", true);
    });

    triggerRequestFn().catch((err) => {
      es.close();
      toast(err.message || "Scan request failed.", true);
    });
  }

  function makeClientScanId() {
    return "scan_" + Math.random().toString(16).slice(2, 12);
  }

  // --- LOAD SAMPLES ---
  async function loadSamples() {
    try {
      const res = await fetch("/api/samples");
      const data = await res.json();
      const list = $("#sampleList");
      list.innerHTML = data.samples
        .map((s) => {
          const isSafe = s.id.includes("hardened");
          return `
            <div class="sample-item">
              <div>
                <div class="sample-item-title">
                  <span>${esc(s.name)}</span>
                  <span class="sample-badge ${isSafe ? "safe" : "risk"}">${esc(s.badge)}</span>
                </div>
                <div class="sample-desc">${esc(s.description)} (${s.files_count} files)</div>
              </div>
              <div class="sample-actions">
                <a class="btn btn-ghost btn-sm" href="/api/samples/${encodeURIComponent(s.id)}/download" title="Download Sample ZIP">⬇ ZIP</a>
                <button class="btn btn-primary btn-sm sample-scan-btn" data-id="${esc(s.id)}" data-name="${esc(s.name)}">Scan Now</button>
              </div>
            </div>
          `;
        })
        .join("");

      list.querySelectorAll(".sample-scan-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const id = btn.getAttribute("data-id");
          const name = btn.getAttribute("data-name");
          state.previousScanBeforeFix = null;
          const sid = makeClientScanId();
          startSseScan(sid, name, async () => {
            const r = await fetch("/api/scan/sample", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                sample_id: id,
                gate_threshold: state.gateThreshold,
                use_live_osv: $("#liveOsvToggle").checked,
                async: true,
                scan_id: sid,
              }),
            });
            if (!r.ok) {
              const err = await r.json();
              throw new Error(err.error || "Failed to start sample scan.");
            }
          });
        });
      });
    } catch {
      $("#sampleList").innerHTML = `<div class="muted-text">Could not load samples.</div>`;
    }
  }

  // --- DASHBOARD RENDER ---
  function computeDynamicGate(summary, threshold) {
    const crit = summary.severity_counts?.CRITICAL || 0;
    const high = summary.severity_counts?.HIGH || 0;
    const score = summary.score;
    if (crit > 0 || score < threshold) {
      return {
        status: "BLOCKED",
        reason:
          crit > 0
            ? `Blocked: ${crit} critical finding(s) must be resolved before deployment.`
            : `Blocked: Security score ${score}/100 is below CI gate threshold (${threshold}).`,
      };
    }
    if (high > 0 || score < 88) {
      return {
        status: "REVIEW_REQUIRED",
        reason: `Caution: Score ${score}/100 meets threshold (${threshold}), but ${high} high-severity issue(s) remain.`,
      };
    }
    return {
      status: "READY_TO_SHIP",
      reason: "Passed all pre-deployment security gates. Safe to ship to production.",
    };
  }

  function loadScanIntoDashboard(scan) {
    state.currentScan = scan;
    state.activeModuleFilter = "all";
    state.activeSeverityFilter = null;
    state.searchQuery = "";
    $("#findingSearchInput").value = "";
    syncModuleFilterPills();
    state.selectedFindingId = scan.findings?.[0]?.id || null;

    $("#noResultsPlaceholder").classList.add("hidden");
    $("#resultsDashboard").classList.remove("hidden");

    // Delta Banner if coming from Auto-Fix
    const deltaBanner = $("#deltaBanner");
    if (state.previousScanBeforeFix && scan.parent_scan_id === state.previousScanBeforeFix.scan_id) {
      const prev = state.previousScanBeforeFix.summary;
      const curr = scan.summary;
      const diff = curr.score - prev.score;
      deltaBanner.classList.remove("hidden");
      deltaBanner.innerHTML = `
        <div>
          <strong>✨ Automated Hardening Applied!</strong>
          <span class="muted-text" style="margin-left:8px;">
            Score improved from <strong>${prev.score}/100 (${prev.gate_status})</strong> to
            <strong style="color:#6ee7b7;">${curr.score}/100 (${curr.gate_status.replace(/_/g, " ")})</strong>
            (${diff >= 0 ? "+" : ""}${diff} pts • Findings: ${prev.total_findings} → ${curr.total_findings})
          </span>
        </div>
        <button class="btn btn-ghost btn-sm" id="dismissDeltaBtn">Dismiss</button>
      `;
      $("#dismissDeltaBtn").addEventListener("click", () => deltaBanner.classList.add("hidden"));
    } else {
      deltaBanner.classList.add("hidden");
    }

    $("#resProjectName").textContent = scan.project_name;
    $("#resMetaInfo").textContent = `${scan.files_scanned} files scanned in ${scan.duration_ms} ms • Source: ${scan.source_type} (${scan.source_ref})`;

    $("#resultsThresholdSlider").value = state.gateThreshold;
    $("#resultsThresholdVal").textContent = state.gateThreshold;

    const dynGate = computeDynamicGate(scan.summary, state.gateThreshold);
    renderScoreGauge($("#scoreGaugeContainer"), scan.summary.score, scan.summary.grade, dynGate.status);
    const stamp = $("#gateStamp");
    stamp.className = `gate-stamp ${dynGate.status}`;
    stamp.textContent = dynGate.status.replace(/_/g, " ");
    $("#gateReason").textContent = dynGate.reason;

    const fixableCount = scan.summary.auto_fixable_count || 0;
    const autoFixBtn = $("#autoFixAllBtn");
    autoFixBtn.disabled = fixableCount === 0;
    autoFixBtn.textContent = fixableCount > 0 ? `✨ Auto-Fix (${fixableCount}) & Re-Scan` : "✓ No Auto-Fixes Needed";

    $("#downloadPatchedBtn").href = `/api/scan/${encodeURIComponent(scan.scan_id)}/download-patched`;
    $("#exportSarifLink").href = `/api/scan/${encodeURIComponent(scan.scan_id)}/export?format=sarif`;
    $("#exportJsonLink").href = `/api/scan/${encodeURIComponent(scan.scan_id)}/export?format=json`;
    $("#exportMdLink").href = `/api/scan/${encodeURIComponent(scan.scan_id)}/export?format=markdown`;

    renderSeverityStrip($("#severityStrip"), scan.summary, state.activeSeverityFilter, (sev) => {
      state.activeSeverityFilter = sev;
      renderSeverityStrip($("#severityStrip"), scan.summary, state.activeSeverityFilter, arguments.callee);
      renderExplorer();
    });

    renderModuleHealth($("#moduleHealthGrid"), scan, (mod) => {
      state.activeModuleFilter = state.activeModuleFilter === mod ? "all" : mod;
      syncModuleFilterPills();
      renderExplorer();
    });

    renderExplorer();
  }

  function getFilteredFindings() {
    if (!state.currentScan) return [];
    const q = state.searchQuery.trim().toLowerCase();
    return (state.currentScan.findings || []).filter((f) => {
      if (state.activeModuleFilter !== "all" && f.module !== state.activeModuleFilter) return false;
      if (state.activeSeverityFilter && f.severity !== state.activeSeverityFilter) return false;
      if (q) {
        const hay = `${f.title} ${f.rule_id} ${f.file} ${f.cve_id || ""} ${f.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderExplorer() {
    const filtered = getFilteredFindings();
    if (!filtered.some((f) => f.id === state.selectedFindingId)) {
      state.selectedFindingId = filtered[0]?.id || null;
    }

    renderFindingsList($("#findingsList"), filtered, state.selectedFindingId, (id) => {
      state.selectedFindingId = id;
      renderExplorer();
    });

    const selectedObj = filtered.find((f) => f.id === state.selectedFindingId) || null;
    renderRemediationDrawer(
      $("#remediationDrawer"),
      selectedObj,
      state.revealSecrets,
      async (text) => {
        try {
          await navigator.clipboard.writeText(text);
          toast("Secure fix copied to clipboard.");
        } catch {
          toast("Clipboard permission denied.", true);
        }
      },
      (findingId) => runAutoFix([findingId])
    );
  }

  async function runAutoFix(findingIds = null) {
    if (!state.currentScan) return;
    state.previousScanBeforeFix = state.currentScan;
    const btn = $("#autoFixAllBtn");
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Applying Patches...";

    try {
      const res = await fetch(`/api/scan/${encodeURIComponent(state.currentScan.scan_id)}/autofix`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ finding_ids: findingIds, rescan: true }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Auto-fix failed.");
      if (data.new_scan) {
        loadScanIntoDashboard(data.new_scan);
        loadHistory();
        toast(`Applied ${data.applied_count} patch(es) and re-scanned project.`);
      }
    } catch (err) {
      toast(err.message || "Could not apply auto-fixes.", true);
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  // --- UPLOAD HANDLERS (ZIP & FOLDER) ---
  function handleZipFile(file) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".zip")) {
      toast("Please select a .zip archive or use 'Select Project Folder'.", true);
      return;
    }
    state.previousScanBeforeFix = null;
    const sid = makeClientScanId();
    const form = new FormData();
    form.append("file", file);
    form.append("gate_threshold", String(state.gateThreshold));
    form.append("use_live_osv", String($("#liveOsvToggle").checked));
    form.append("async", "true");
    form.append("scan_id", sid);

    startSseScan(sid, file.name, async () => {
      const res = await fetch("/api/scan/zip", { method: "POST", body: form });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || "ZIP upload scan failed.");
      }
    });
  }

  async function handleFolderFiles(fileList) {
    const arr = Array.from(fileList || []);
    if (!arr.length) return;
    const skip = ["node_modules/", ".git/", "__pycache__/", "venv/", ".venv/", "dist/", "build/"];
    const filesMap = {};
    let count = 0;

    for (const f of arr) {
      if (count >= 250) break;
      const rel = (f.webkitRelativePath || f.name).replace(/\\/g, "/");
      if (skip.some((s) => rel.includes(s))) continue;
      if (f.size > 350 * 1024) continue;
      if (/\.(png|jpe?g|gif|webp|ico|pdf|woff2?|zip|exe|dll|mp4)$/i.test(rel)) continue;
      const cleanRel = rel.includes("/") ? rel.split("/").slice(1).join("/") : rel;
      if (!cleanRel) continue;
      filesMap[cleanRel] = await f.text();
      count++;
    }

    if (!Object.keys(filesMap).length) {
      toast("No scannable text or config files found in folder.", true);
      return;
    }

    const folderName = (arr[0].webkitRelativePath || "Local Folder").split("/")[0] || "Local Folder";
    state.previousScanBeforeFix = null;
    const sid = makeClientScanId();
    startSseScan(sid, folderName, async () => {
      const res = await fetch("/api/scan/snippet", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          project_name: folderName,
          files: filesMap,
          gate_threshold: state.gateThreshold,
          use_live_osv: $("#liveOsvToggle").checked,
          async: true,
          scan_id: sid,
        }),
      });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || "Folder audit failed.");
      }
    });
  }

  // --- HISTORY ---
  async function loadHistory() {
    try {
      const res = await fetch("/api/history?limit=25");
      const data = await res.json();
      const scans = data.scans || [];
      $("#historyCountBadge").textContent = scans.length;

      renderHistory(
        $("#historyTableWrap"),
        scans,
        async (scanId) => {
          const r = await fetch(`/api/scan/${encodeURIComponent(scanId)}`);
          if (!r.ok) return toast("Could not load scan.", true);
          const scanObj = await r.json();
          state.previousScanBeforeFix = null;
          loadScanIntoDashboard(scanObj);
          switchView("results");
        },
        async (scanId) => {
          await fetch(`/api/scan/${encodeURIComponent(scanId)}`, { method: "DELETE" });
          loadHistory();
          toast("Removed scan from history.");
        }
      );
    } catch {
      /* ignore */
    }
  }

  // --- INIT LISTENERS ---
  function init() {
    // Top navigation
    $$(".nav-pill").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
    });
    $("#brandHome").addEventListener("click", () => switchView("launchpad"));
    $$("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.getAttribute("data-jump")));
    });

    // Dock tabs
    $$(".dock-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        $$(".dock-tab").forEach((t) => t.classList.remove("active"));
        $$(".dock-panel").forEach((p) => p.classList.remove("active"));
        tab.classList.add("active");
        $(`#tab-${tab.getAttribute("data-tab")}`).classList.add("active");
      });
    });

    // Threshold sliders (kept in sync)
    const syncThreshold = (val) => {
      state.gateThreshold = Number(val);
      $("#gateThresholdValue").textContent = val;
      $("#gateThresholdInput").value = val;
      $("#resultsThresholdVal").textContent = val;
      $("#resultsThresholdSlider").value = val;
      updateCicdCode();
      if (state.currentScan) {
        const dyn = computeDynamicGate(state.currentScan.summary, state.gateThreshold);
        renderScoreGauge($("#scoreGaugeContainer"), state.currentScan.summary.score, state.currentScan.summary.grade, dyn.status);
        const stamp = $("#gateStamp");
        stamp.className = `gate-stamp ${dyn.status}`;
        stamp.textContent = dyn.status.replace(/_/g, " ");
        $("#gateReason").textContent = dyn.reason;
      }
    };
    $("#gateThresholdInput").addEventListener("input", (e) => syncThreshold(e.target.value));
    $("#resultsThresholdSlider").addEventListener("input", (e) => syncThreshold(e.target.value));

    // Dropzone & file inputs
    const dz = $("#dropzone");
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      const files = e.dataTransfer.files;
      if (files.length === 1 && files[0].name.toLowerCase().endsWith(".zip")) {
        handleZipFile(files[0]);
      } else if (files.length > 0) {
        handleFolderFiles(files);
      }
    });
    $("#zipFileInput").addEventListener("change", (e) => handleZipFile(e.target.files[0]));
    $("#folderInput").addEventListener("change", (e) => handleFolderFiles(e.target.files));

    // Git URL scan
    $$(".chip-btn").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("#gitUrlInput").value = chip.getAttribute("data-url");
      });
    });
    $("#scanGitBtn").addEventListener("click", () => {
      const url = $("#gitUrlInput").value.trim();
      if (!url) return toast("Enter a public GitHub or Git repository URL.", true);
      state.previousScanBeforeFix = null;
      const sid = makeClientScanId();
      startSseScan(sid, url, async () => {
        const res = await fetch("/api/scan/git", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repo_url: url,
            gate_threshold: state.gateThreshold,
            use_live_osv: $("#liveOsvToggle").checked,
            async: true,
            scan_id: sid,
          }),
        });
        if (!res.ok) {
          const err = await res.json();
          throw new Error(err.error || "Git scan failed.");
        }
      });
    });

    // Snippet sandbox
    $("#snippetPresetSelect").addEventListener("change", (e) => {
      const preset = SNIPPET_PRESETS[e.target.value];
      if (!preset) return;
      $("#snippetFilename").value = preset.filename;
      $("#snippetEditor").value = preset.code;
    });
    $("#scanSnippetBtn").addEventListener("click", () => {
      const fname = $("#snippetFilename").value.trim() || "snippet.txt";
      const code = $("#snippetEditor").value;
      if (!code.trim()) return toast("Paste code or config before auditing.", true);
      state.previousScanBeforeFix = null;
      const sid = makeClientScanId();
      startSseScan(sid, fname, async () => {
        const res = await fetch("/api/scan/snippet", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            project_name: `Sandbox: ${fname}`,
            files: { [fname]: code },
            gate_threshold: state.gateThreshold,
            use_live_osv: $("#liveOsvToggle").checked,
            async: true,
            scan_id: sid,
          }),
        });
        if (!res.ok) {
          const err = await res.json();
          throw new Error(err.error || "Snippet scan failed.");
        }
      });
    });

    // Results filters
    $$("#moduleFilterPills .filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.activeModuleFilter = pill.getAttribute("data-module");
        syncModuleFilterPills();
        renderExplorer();
      });
    });
    $("#findingSearchInput").addEventListener("input", (e) => {
      state.searchQuery = e.target.value;
      renderExplorer();
    });
    $("#revealSecretsToggle").addEventListener("change", (e) => {
      state.revealSecrets = e.target.checked;
      renderExplorer();
    });

    // Auto-fix all
    $("#autoFixAllBtn").addEventListener("click", () => runAutoFix(null));

    // Export dropdown
    $("#exportToggleBtn").addEventListener("click", (e) => {
      e.stopPropagation();
      $("#exportMenu").classList.toggle("hidden");
    });
    document.addEventListener("click", () => $("#exportMenu").classList.add("hidden"));

    // CI/CD copy buttons
    $("#copyGhActionBtn").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("#ghActionCode").textContent);
      toast("GitHub Actions workflow copied.");
    });
    $("#copyCliGateBtn").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("#cliGateCode").textContent);
      toast("CLI gate script copied.");
    });

    $("#refreshHistoryBtn").addEventListener("click", loadHistory);

    loadSamples();
    loadHistory();
    updateCicdCode();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
