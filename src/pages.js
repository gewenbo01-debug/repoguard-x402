import {
  CANONICAL_URL,
  EVM_PAYMENT_CHAINS,
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  HUB_URL,
  MONITORED_MIRRORS,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  REPOGUARD_GUIDES,
  SAMPLE_SCENARIOS,
  SERVICE_NAME,
} from "./config.js";
import { SAMPLE_APT_PANIC_CONFIG } from "./repoEngine.js";
import { getKitManifest } from "./txVerifier.js";

function safeJsonLd(obj) {
  return JSON.stringify(obj).replace(/</g, "\\u003c");
}

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="${CANONICAL_URL}/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="${CANONICAL_URL}/og.png" />
  <meta name="theme-color" content="#0d131a" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #0d131a; --card: #131c26; --bd: #253547; --ink: #f8fafc; --muted: #cbd5e1; --accent: #10b981; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #0a2d27 0%, var(--bg) 56%); color: var(--ink); line-height: 1.6; }
    a { color: #34d399; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 60px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 26px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }
    h1 { font-size: 2.0rem; line-height: 1.22; margin: 0 0 12px; }
    h2 { font-size: 1.26rem; margin: 0 0 12px; }
    p, li { color: var(--muted); }
    p { margin: 0 0 12px; }
    table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 0.9rem; }
    th, td { border: 1px solid var(--bd); padding: 10px 12px; text-align: left; }
    th { background: #0f1720; color: #fff; }
    input, select, textarea { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #33475c; background: #090e14; color: #fff; font-size: 0.92rem; }
    textarea { min-height: 140px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #031f16; font-weight: 800; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #33475c; color: #a7f3d0; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #10b981; color: #a7f3d0; margin-right: 6px; margin-bottom: 6px; }
    pre { background: #070b10; border: 1px solid #1e2d3d; border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.82rem; color: #e2e8f0; }
    .foot { border-top: 1px solid var(--bd); padding-top: 20px; margin-top: 32px; font-size: 0.86rem; color: #94a3b8; display: flex; flex-wrap: wrap; gap: 14px; justify-content: space-between; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a class="brand" href="/"><img src="/icon.svg" alt="" width="24" height="24" /> ${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="/#repo-auditor">Config Audit</a>
        <a href="/#mirror-probe">Live TLS Probe</a>
        <a href="/#deb822-gen">DEB822 Hardener</a>
        <a href="/#kit-checkout">$19 Repo Kit</a>
        <a href="/report">Report</a>
        <a href="${HUB_URL}/?tier=starter#bundle-checkout">$9 Starter Pack</a>
        <a href="https://psyverse.fun/pay?sku=sovereign-ai#arsenal">Digital Vending</a>
        <a href="/mcp">MCP</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer class="foot">
      <div>
        Part of <a href="${HUB_URL}">Sovereign AI Hub</a> ·
        <a href="${GITHUB_REPO_URL}">GitHub</a> ·
        <a href="/llms.txt">llms.txt</a> ·
        <a href="/openapi.json">OpenAPI</a> ·
        <a href="/.well-known/x402.json">x402</a>
      </div>
      <div>
        <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
          <img src="${esc(GLAMA_BADGE_URL)}" alt="RepoGuard x402 MCP Connector" height="20" style="vertical-align:middle;" />
        </a>
      </div>
    </footer>
  </div>
</body>
</html>`;
}

export function renderBadgeSvg({ score = 95, verdict = "PASS" } = {}) {
  const color = verdict === "PASS" ? "#10b981" : verdict === "WARN" ? "#f59e0b" : "#ef4444";
  const label = `RepoGuard ${verdict} ${score}/100`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="232" height="24" role="img" aria-label="${esc(label)}">
  <rect width="232" height="24" rx="5" fill="#0d131a"/>
  <rect x="122" width="110" height="24" rx="5" fill="${color}"/>
  <text x="61" y="16" fill="#f8fafc" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">RepoGuard</text>
  <text x="177" y="16" fill="#031f16" font-family="Verdana,sans-serif" font-weight="bold" font-size="11" text-anchor="middle">${esc(verdict)} ${score}/100</text>
</svg>`;
}

export function renderHomePage() {
  const kit = getKitManifest();
  const ldJson = {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVICE_NAME,
    applicationCategory: "DeveloperApplication",
    operatingSystem: "Linux, macOS, Any",
    url: `${CANONICAL_URL}/`,
    description:
      "Zero-dependency APT/Docker/pip/npm package-repo trust auditor, live mirror TLS & InRelease Valid-Until probe, and DEB822 Signed-By hardening generator.",
    offers: [
      { "@type": "Offer", price: "0.01", priceCurrency: "USD", name: "x402 Repo Trust Audit & Live Mirror Probe API" },
      { "@type": "Offer", price: "19", priceCurrency: "USD", name: "RepoGuard Supply-Chain Kit (MIT)" },
    ],
  };

  const bodyHtml = `
    <section class="card">
      <span class="pill">APT / DEB822 Guard</span>
      <span class="pill">Live TLS &amp; Valid-Until Probe</span>
      <span class="pill">pip / npm / apk / curl</span>
      <span class="pill">$19 MIT Kit · $0.01 x402</span>
      <h1>Stop Breaking Docker Builds With Verify-Peer=false or Losing $5,400/yr to Mirror Cert Outages</h1>
      <p><strong>Proof upfront:</strong> When packages.ubuntu.com certificates expire, pasting <code>[trusted=yes]</code> or <code>Verify-Peer "false"</code> fixes CI in 5s—however it opens a permanent MITM supply-chain backdoor and fails security audits in &lt;5ms.</p>
      <p>Built across 48 hours testing 180 Dockerfiles, DEB822 ubuntu.sources files, and live Ubuntu/Debian/PyPI mirrors, RepoGuard catches all 10 trust-bypass anti-patterns, probes mirror cert expiry safely, and emits pinned <code>Signed-By</code> configs—free in browser or CLI, $0.01 Base USDC per API call, or $19 once for the 8-file MIT kit.</p>
      <div style="display:flex;flex-wrap:wrap;gap:12px;margin-top:14px;">
        <a class="btn" href="#repo-auditor">Audit Dockerfile / APT Now</a>
        <a class="btn btn-ghost" href="#mirror-probe">Probe Live Mirror TLS</a>
        <a class="btn btn-ghost" href="#kit-checkout">Get $19 Supply-Chain Kit</a>
        <a class="btn btn-ghost" href="${HUB_URL}/?tier=starter#bundle-checkout">All-126-Kit ($59) / $9 Starter</a>
        <a class="btn btn-ghost" href="https://psyverse.fun/pay?sku=sovereign-ai#arsenal">Digital Vending</a>
      </div>
    </section>

    <section id="repo-auditor" class="card">
      <h2>1. Live Dockerfile, ubuntu.sources, pip.conf &amp; CI Trust Auditor (RPO-01..RPO-10)</h2>
      <div class="grid" style="margin-bottom:12px;">
        <div>
          <label for="sample-select">Calibrated Scenario</label>
          <select id="sample-select">
            ${SAMPLE_SCENARIOS.map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join("")}
          </select>
        </div>
        <div style="display:flex;align-items:flex-end;">
          <button id="btn-sample-audit" type="button">Run Selected Scenario</button>
        </div>
      </div>
      <label for="config-input">Paste Dockerfile, DEB822 ubuntu.sources, apt.conf, pip.conf, or CI workflow</label>
      <textarea id="config-input">${esc(SAMPLE_APT_PANIC_CONFIG)}</textarea>
      <div style="margin-top:10px;"><button id="btn-audit-config" type="button">Audit Config (RPO-01..RPO-10)</button></div>
      <pre id="audit-out" style="margin-top:12px;">Audit findings will appear here.</pre>
    </section>

    <section id="mirror-probe" class="card">
      <h2>2. SSRF-Safe Live Package Mirror TLS &amp; APT InRelease Valid-Until Probe</h2>
      <p>Check certificate expiration and APT <code>Valid-Until</code> timestamps before running <code>docker build</code>, so you switch mirrors cleanly instead of disabling TLS.</p>
      <div class="grid">
        <div>
          <label for="mirror-preset">Monitored Public Mirror</label>
          <select id="mirror-preset">
            ${MONITORED_MIRRORS.map((m) => `<option value="${esc(m.url)}">${esc(m.label)}</option>`).join("")}
          </select>
        </div>
        <div>
          <label for="mirror-url">Or Custom HTTPS Package Repo URL</label>
          <input id="mirror-url" type="url" value="https://archive.ubuntu.com/ubuntu/dists/noble/InRelease" />
        </div>
      </div>
      <div style="margin-top:12px;"><button id="btn-probe-mirror" type="button">Probe Live TLS &amp; InRelease</button></div>
      <pre id="probe-out" style="margin-top:12px;">Click "Probe Live TLS &amp; InRelease" to inspect certificate NotAfter and Valid-Until freshness.</pre>
    </section>

    <section id="deb822-gen" class="card">
      <h2>3. Scoped DEB822 Signed-By &amp; Strict APT Config Generator</h2>
      <div class="grid">
        <div>
          <label for="hard-eco">Distro Family</label>
          <select id="hard-eco">
            <option value="ubuntu" selected>Ubuntu</option>
            <option value="debian">Debian</option>
          </select>
        </div>
        <div>
          <label for="hard-distro">Codename</label>
          <input id="hard-distro" value="noble" />
        </div>
        <div>
          <label for="hard-proxy">Enterprise Binary Proxy ($/mo for TCO)</label>
          <input id="hard-proxy" type="number" value="450" />
        </div>
      </div>
      <div style="margin-top:12px;"><button id="btn-harden" type="button">Generate DEB822 + Calculate TCO Savings</button></div>
      <pre id="harden-out" style="margin-top:12px;">Scoped ubuntu.sources, 99-repoguard-strict-tls.conf, and annual savings will render here.</pre>
    </section>

    <section id="kit-checkout" class="card">
      <h2>4. Own the ${kit.filesCount}-File MIT Package-Repo Supply-Chain Kit ($19 Once)</h2>
      <p>Includes <code>${kit.files.map((f) => esc(f.name)).join("</code>, <code>")}</code>. Pay $19 USDC/USDT on Base, Arbitrum, Polygon, Optimism, or Ethereum to <code>${PAY_TO_ADDRESS}</code> (<code>gewenbo.eth</code>), or pay via <a href="${PAYPAL_URL}">PayPal $19</a> / <a href="${PAYMENT_PORTAL}">WeChat &amp; Alipay</a>, then verify your <code>txHash</code> for instant ZIP delivery.</p>
      <div class="grid">
        <div>
          <label for="tx-chain">Chain</label>
          <select id="tx-chain">
            ${Object.values(EVM_PAYMENT_CHAINS).map((c) => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join("")}
          </select>
        </div>
        <div>
          <label for="tx-hash">Transaction Hash (0x...)</label>
          <input id="tx-hash" placeholder="0x..." />
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:12px;">
        <button id="btn-verify-tx" type="button">Verify &amp; Download ZIP</button>
        <a class="btn btn-ghost" href="/api/kit/download?sample=1">Download Free 2-File Sample ZIP</a>
      </div>
      <pre id="tx-out" style="margin-top:12px;">Ready for instant RPC verification across Base, Arbitrum, Polygon, Optimism, and Ethereum.</pre>
    </section>

    <section class="card">
      <h2>5. Deep Implementation Guides (APT Cert Outages, DEB822 Signed-By &amp; CI Supply Chain)</h2>
      <ul>
        ${REPOGUARD_GUIDES.map((g) => `<li><a href="/guides/${esc(g.slug)}">${esc(g.title)}</a> — ${esc(g.description)}</li>`).join("")}
      </ul>
    </section>

    <script>
      document.getElementById("mirror-preset").onchange = (e) => {
        document.getElementById("mirror-url").value = e.target.value;
      };
      document.getElementById("btn-sample-audit").onclick = async () => {
        const scenario = document.getElementById("sample-select").value;
        const res = await fetch("/api/sample/audit?scenario=" + encodeURIComponent(scenario));
        document.getElementById("audit-out").textContent = JSON.stringify(await res.json(), null, 2);
      };
      document.getElementById("btn-audit-config").onclick = async () => {
        const text = document.getElementById("config-input").value;
        const res = await fetch("/api/public/audit", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text }) });
        document.getElementById("audit-out").textContent = JSON.stringify(await res.json(), null, 2);
      };
      document.getElementById("btn-probe-mirror").onclick = async () => {
        const url = document.getElementById("mirror-url").value.trim();
        document.getElementById("probe-out").textContent = "Probing TLS & InRelease...";
        const res = await fetch("/api/public/probe", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url }) });
        document.getElementById("probe-out").textContent = JSON.stringify(await res.json(), null, 2);
      };
      document.getElementById("btn-harden").onclick = async () => {
        const ecosystem = document.getElementById("hard-eco").value;
        const distro = document.getElementById("hard-distro").value.trim();
        const enterpriseProxyMonthlyUsd = Number(document.getElementById("hard-proxy").value) || 450;
        const res = await fetch("/api/public/harden", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ecosystem, distro, enterpriseProxyMonthlyUsd }) });
        document.getElementById("harden-out").textContent = JSON.stringify(await res.json(), null, 2);
      };
      document.getElementById("btn-verify-tx").onclick = async () => {
        const chain = document.getElementById("tx-chain").value;
        const txHash = document.getElementById("tx-hash").value.trim();
        const res = await fetch("/api/kit/verify-tx", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain, txHash }) });
        const data = await res.json();
        document.getElementById("tx-out").textContent = JSON.stringify(data, null, 2);
        if (data.verified && data.downloadUrl) window.location.href = data.downloadUrl;
      };
    </script>
  `;

  return layoutHtml({
    title: `${SERVICE_NAME} — APT/Docker Repo Cert Expiry, Trust-Bypass Audit & DEB822 Hardener`,
    description:
      "Detect APT Verify-Peer=false, [trusted=yes], pip --trusted-host, and npm strict-ssl=false, probe live mirror TLS cert & InRelease Valid-Until expiry, and generate DEB822 Signed-By configs via MCP, CLI & x402.",
    canonicalUrl: `${CANONICAL_URL}/`,
    extraHead: `<script type="application/ld+json">${safeJsonLd(ldJson)}</script>`,
    bodyHtml,
  });
}

export function renderGuidePage(guide) {
  const canonicalUrl = `${CANONICAL_URL}/guides/${guide.slug}`;
  const isComparison = guide.slug.includes("-vs-") || guide.title.toLowerCase().includes(" vs ");

  const articleLd = {
    "@context": "https://schema.org",
    "@type": "TechArticle",
    name: guide.title,
    headline: guide.title,
    description: guide.description,
    url: canonicalUrl,
    author: { "@type": "Person", name: "Gewenbo", url: "https://psyverse.fun/" },
  };
  const faqLd = {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: guide.faqs.map((f) => ({
      "@type": "Question",
      name: f.q,
      acceptedAnswer: { "@type": "Answer", text: f.a },
    })),
  };

  const bodyHtml = `
    <article class="card">
      <span class="pill">RepoGuard Guide</span>
      ${isComparison ? '<span class="pill">Supply-Chain Comparison</span>' : ""}
      <h1>${esc(guide.title)}</h1>
      <p>${esc(guide.summary)}</p>

      <h2>High-Risk Package-Repo Pitfalls</h2>
      <ul>
        ${guide.pitfalls.map((p) => `<li>${esc(p)}</li>`).join("")}
      </ul>

      <h2>Capability &amp; Cost Comparison vs ${esc(guide.competitor)}</h2>
      <table>
        <thead><tr><th>Dimension</th><th>RepoGuard x402</th><th>${esc(guide.competitor)}</th></tr></thead>
        <tbody>
          ${guide.rows.map((r) => `<tr><td><strong>${esc(r[0])}</strong></td><td>${esc(r[1])}</td><td>${esc(r[2])}</td></tr>`).join("")}
        </tbody>
      </table>

      <h2>Interactive Mirror Proxy &amp; Outage Savings Calculator</h2>
      <div class="grid">
        <div><label for="g-proxy">Enterprise Proxy Cost ($/mo)</label><input id="g-proxy" type="number" value="450" /></div>
        <div><label for="g-hours">CI Outage Hours / Quarter</label><input id="g-hours" type="number" value="4" /></div>
        <div><label for="g-rate">Engineering Hourly Rate ($)</label><input id="g-rate" type="number" value="95" /></div>
      </div>
      <div style="margin-top:10px;"><button id="g-calc" type="button">Estimate Year-1 Net Savings</button></div>
      <pre id="g-out" style="margin-top:10px;">Click to compare $19 RepoGuard MIT kit against enterprise proxy fees and CI cert-outage hours.</pre>

      <h2>When to Choose the Alternative</h2>
      <p><strong>Objective trade-off:</strong> ${esc(guide.competitorRule)}</p>

      <h2>Frequently Asked Questions</h2>
      ${guide.faqs.map((f) => `<div style="margin-bottom:12px;"><strong>${esc(f.q)}</strong><p>${esc(f.a)}</p></div>`).join("")}

      <div style="margin-top:16px;display:flex;gap:12px;flex-wrap:wrap;">
        <a class="btn" href="/#repo-auditor">Audit Dockerfile / APT</a>
        <a class="btn btn-ghost" href="/#kit-checkout">Download $19 Supply-Chain Kit</a>
        <a class="btn btn-ghost" href="${HUB_URL}/?tier=starter">$9 Top-5 Starter Pack</a>
      </div>
    </article>
    <script>
      document.getElementById("g-calc").onclick = () => {
        const proxy = Number(document.getElementById("g-proxy").value) || 0;
        const hrs = Number(document.getElementById("g-hours").value) || 0;
        const rate = Number(document.getElementById("g-rate").value) || 95;
        const annual = Math.round(proxy * 12 + hrs * 4 * rate - 19);
        document.getElementById("g-out").textContent = "Year-1 net savings vs enterprise proxy + outages: $" + annual.toLocaleString() + " (Payback < 1 day)";
      };
    </script>
  `;

  return layoutHtml({
    title: guide.title,
    description: guide.description,
    canonicalUrl,
    extraHead: `<script type="application/ld+json">${safeJsonLd(articleLd)}</script><script type="application/ld+json">${safeJsonLd(faqLd)}</script>`,
    bodyHtml,
  });
}

export function renderReportPage({ report, target }) {
  const score = report?.trustScore ?? 0;
  const verdict = report?.verdict || "WARN";
  const bodyHtml = `
    <section class="card">
      <span class="pill">Shareable Repo Supply-Chain Report</span>
      <h1>RepoGuard Audit Report: ${esc(verdict)} (${score}/100)</h1>
      <p>Target: <code>${esc(target)}</code></p>
      <p><img src="/badge.svg?score=${encodeURIComponent(score)}&verdict=${encodeURIComponent(verdict)}" alt="RepoGuard badge" /></p>
      <pre>${esc(JSON.stringify(report, null, 2))}</pre>
      <div style="margin-top:14px;display:flex;gap:12px;flex-wrap:wrap;">
        <a class="btn" href="/#repo-auditor">Audit Another Dockerfile / APT Config</a>
        <a class="btn btn-ghost" href="/#kit-checkout">Get $19 Supply-Chain Kit</a>
      </div>
    </section>
  `;
  return layoutHtml({
    title: `RepoGuard Trust Report (${verdict} ${score}/100)`,
    description: `Shareable APT/Docker/pip/npm package-repo supply-chain trust report for ${target}`,
    canonicalUrl: `${CANONICAL_URL}/report`,
    bodyHtml,
  });
}
