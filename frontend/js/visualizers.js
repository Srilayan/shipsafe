/**
 * Visualizers for SecureShip:
 * 1) Animated SVG Launch Readiness Radial Gauge
 * 2) Interactive Attack-Surface & Blast-Radius Topology Map
 */

window.SecureShipViz = (function () {
  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function scoreColor(score, gateStatus) {
    if (gateStatus === "BLOCKED") return "#f43f5e";
    if (gateStatus === "REVIEW_REQUIRED") return "#f59e0b";
    return score >= 90 ? "#10b981" : "#14b8a6";
  }

  function renderScoreGauge(container, score, grade, gateStatus) {
    if (!container) return;
    const radius = 78;
    const circumference = 2 * Math.PI * radius;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const offset = circumference * (1 - clamped / 100);
    const stroke = scoreColor(clamped, gateStatus);

    container.innerHTML = `
      <svg viewBox="0 0 196 196" width="196" height="196" role="img" aria-label="Security Score ${clamped} out of 100">
        <defs>
          <filter id="glowArc">
            <feGaussianBlur stdDeviation="3.5" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>
        <circle cx="98" cy="98" r="${radius}" fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="14"/>
        <circle cx="98" cy="98" r="${radius - 14}" fill="none" stroke="rgba(20,184,166,0.12)" stroke-width="1.5" stroke-dasharray="4 6"/>
        <circle
          cx="98" cy="98" r="${radius}"
          fill="none"
          stroke="${stroke}"
          stroke-width="14"
          stroke-linecap="round"
          stroke-dasharray="${circumference.toFixed(2)}"
          stroke-dashoffset="${offset.toFixed(2)}"
          transform="rotate(-90 98 98)"
          filter="url(#glowArc)"
          style="transition: stroke-dashoffset 0.7s cubic-bezier(0.22, 1, 0.36, 1), stroke 0.3s ease;"
        />
        <text x="98" y="88" text-anchor="middle" fill="#f8fafc" font-family="Space Grotesk, sans-serif" font-size="42" font-weight="700">${clamped}</text>
        <text x="98" y="110" text-anchor="middle" fill="#94a3b8" font-family="Inter, sans-serif" font-size="11" font-weight="600" letter-spacing="1.4">SECURITY SCORE</text>
        <text x="98" y="134" text-anchor="middle" fill="${stroke}" font-family="Space Grotesk, sans-serif" font-size="15" font-weight="700">GRADE ${esc(grade)}</text>
      </svg>
    `;
  }

  function renderTopology(container, scan, onNodeSelect) {
    if (!container || !scan) {
      if (container) {
        container.innerHTML = `<div class="drawer-empty">Run a scan first to visualize your deployment blast radius.</div>`;
      }
      return;
    }

    const counts = scan.summary.module_counts || {};
    const scores = scan.summary.module_scores || {};
    const gate = scan.summary.gate_status;

    const nodes = [
      { id: "secrets", label: "Source & Secrets", icon: "🔑", x: 110, y: 110, count: counts.secrets || 0, score: scores.secrets ?? 100 },
      { id: "dependencies", label: "Dependencies", icon: "🛡️", x: 110, y: 260, count: counts.dependencies || 0, score: scores.dependencies ?? 100 },
      { id: "container", label: "Docker / K8s", icon: "🐳", x: 430, y: 110, count: counts.container || 0, score: scores.container ?? 100 },
      { id: "iac", label: "Cloud & IaC", icon: "☁️", x: 430, y: 260, count: counts.iac || 0, score: scores.iac ?? 100 },
    ];

    const centerColor = gate === "BLOCKED" ? "#f43f5e" : gate === "REVIEW_REQUIRED" ? "#f59e0b" : "#10b981";
    const nodeColor = (n) => (n.count === 0 ? "#10b981" : n.score < 60 ? "#f43f5e" : "#f59e0b");

    const linesSvg = nodes
      .map((n) => {
        const col = nodeColor(n);
        const width = n.count > 0 ? Math.min(5, 1.5 + n.count * 0.6) : 1.5;
        const dash = n.count > 0 ? "6 4" : "none";
        return `<line x1="${n.x + 85}" y1="${n.y + 32}" x2="725" y2="205" stroke="${col}" stroke-opacity="0.65" stroke-width="${width}" stroke-dasharray="${dash}" />`;
      })
      .join("");

    const nodesSvg = nodes
      .map((n) => {
        const col = nodeColor(n);
        return `
          <g class="topo-node" data-module="${n.id}" style="cursor:pointer;">
            <rect x="${n.x - 85}" y="${n.y - 32}" width="190" height="84" rx="14" fill="#0b1422" stroke="${col}" stroke-width="2" />
            <text x="${n.x - 65}" y="${n.y}" fill="#f1f5f9" font-size="14" font-weight="700" font-family="Space Grotesk, sans-serif">${n.icon} ${esc(n.label)}</text>
            <text x="${n.x - 65}" y="${n.y + 22}" fill="#94a3b8" font-size="12" font-family="Inter, sans-serif">${n.count} finding(s) • Health ${n.score}%</text>
            <text x="${n.x - 65}" y="${n.y + 39}" fill="${col}" font-size="11" font-weight="600" font-family="Inter, sans-serif">Click to inspect →</text>
          </g>
        `;
      })
      .join("");

    container.innerHTML = `
      <svg viewBox="0 0 920 370" width="100%" style="min-width:680px; display:block;" role="img" aria-label="Deployment Blast Radius Topology">
        <defs>
          <radialGradient id="gateGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stop-color="${centerColor}" stop-opacity="0.35" />
            <stop offset="100%" stop-color="${centerColor}" stop-opacity="0" />
          </radialGradient>
        </defs>
        <!-- Layer interconnections -->
        <line x1="120" y1="142" x2="430" y2="142" stroke="rgba(148,163,184,0.22)" stroke-width="1.5" stroke-dasharray="4 4"/>
        <line x1="120" y1="292" x2="430" y2="292" stroke="rgba(148,163,184,0.22)" stroke-width="1.5" stroke-dasharray="4 4"/>
        ${linesSvg}
        ${nodesSvg}
        <!-- Ship Gate Target -->
        <circle cx="775" cy="205" r="88" fill="url(#gateGlow)" />
        <rect x="690" y="148" width="185" height="114" rx="18" fill="#08101c" stroke="${centerColor}" stroke-width="2.5"/>
        <text x="782" y="184" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="700" letter-spacing="1.2">PRE-DEPLOY GATE</text>
        <text x="782" y="212" text-anchor="middle" fill="${centerColor}" font-size="17" font-weight="700" font-family="Space Grotesk, sans-serif">${esc(gate.replace(/_/g, " "))}</text>
        <text x="782" y="238" text-anchor="middle" fill="#e2e8f0" font-size="13" font-weight="600">Score: ${scan.summary.score}/100</text>
      </svg>
    `;

    container.querySelectorAll(".topo-node").forEach((el) => {
      el.addEventListener("click", () => {
        const mod = el.getAttribute("data-module");
        if (onNodeSelect) onNodeSelect(mod);
      });
    });
  }

  return { renderScoreGauge, renderTopology, esc };
})();
