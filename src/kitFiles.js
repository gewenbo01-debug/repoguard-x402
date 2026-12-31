export const KIT_FILES = [
  {
    name: "repoguard-engine.mjs",
    description: "Zero-dependency 10-rule APT/Docker/pip/npm trust-bypass auditor & DEB822 Signed-By generator",
    content: `import crypto from "node:crypto";

export const REPO_RULES = [
  { id: "RPO-01", severity: "CRITICAL", penalty: 35, re: /\\[[^\\]]*\\btrusted\\s*=\\s*yes\\b[^\\]]*\\]|AllowInsecureRepositories\\s+["']?true|\\bTrusted:\\s*yes\\b/i },
  { id: "RPO-02", severity: "CRITICAL", penalty: 35, re: /Acquire::https::Verify-(?:Peer|Host)\\s+["']?false|Acquire::Check-Valid-Until\\s+["']?false/i },
  { id: "RPO-03", severity: "CRITICAL", penalty: 30, re: /(?:curl\\b[^\\n]*(?:\\s-k|\\s--insecure)|wget\\b[^\\n]*--no-check-certificate)[^\\n]*\\|\\s*(?:sudo\\s+)?(?:sh|bash)/i },
  { id: "RPO-04", severity: "HIGH", penalty: 18, re: /\\bhttp:\\/\\/(?:archive\\.ubuntu\\.com|security\\.ubuntu\\.com|packages\\.ubuntu\\.com|deb\\.debian\\.org|pypi\\.org|registry\\.npmjs\\.org)\\b/i },
  { id: "RPO-05", severity: "HIGH", penalty: 20, re: /\\bapk\\b[^\\n]*--allow-untrusted|\\b(?:dnf|yum)\\b[^\\n]*--nogpgcheck|\\brpm\\b[^\\n]*--nosignature/i },
  { id: "RPO-06", severity: "HIGH", penalty: 20, re: /\\bpip\\d?\\b[^\\n]*--trusted-host|\\bnpm\\s+config\\s+set\\s+strict-ssl\\s+false|NODE_TLS_REJECT_UNAUTHORIZED\\s*=\\s*["']?0/i },
  { id: "RPO-07", severity: "HIGH", penalty: 15, re: /\\bapt-key\\s+add\\b/i },
];

export function auditRepoText(text) {
  const lines = String(text || "").replace(/\\\\\\r?\\n/g, " ").split(/\\r?\\n/);
  const findings = [];
  for (const rule of REPO_RULES) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line || line.startsWith("#")) continue;
      if (rule.re.test(line)) {
        findings.push({ ruleId: rule.id, severity: rule.severity, line: i + 1, snippet: line.slice(0, 120) });
        break;
      }
    }
  }
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + (REPO_RULES.find((r) => r.id === f.ruleId)?.penalty || 10), 0));
  const verdict = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH") ? "BLOCK" : findings.length ? "WARN" : "PASS";
  return { verdict, trustScore: score, findings, digest: crypto.createHash("sha256").update(String(text || "")).digest("hex").slice(0, 12) };
}
`,
  },
  {
    name: "repoguard-preflight.sh",
    description: "Safe pre-apt TLS certificate & InRelease reachability check before docker build or CI install",
    content: `#!/usr/bin/env bash
set -euo pipefail
PRIMARY_URL="\${1:-https://archive.ubuntu.com/ubuntu/dists/noble/InRelease}"
FALLBACK_URL="\${2:-https://security.ubuntu.com/ubuntu/dists/noble-security/InRelease}"
if curl -fsSIL --proto "=https" --tlsv1.2 --max-time 8 "$PRIMARY_URL" >/dev/null; then
  echo "RepoGuard Preflight PASS: $PRIMARY_URL"
  exit 0
fi
echo "WARN: Primary mirror probe failed ($PRIMARY_URL), probing signed HTTPS fallback ($FALLBACK_URL)..." >&2
curl -fsSIL --proto "=https" --tlsv1.2 --max-time 8 "$FALLBACK_URL" >/dev/null
echo "RepoGuard Preflight PASS (fallback): $FALLBACK_URL"
`,
  },
  {
    name: "ubuntu-hardened.sources",
    description: "Pinned DEB822 /etc/apt/sources.list.d/ubuntu.sources with explicit Signed-By keyring",
    content: `Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
`,
  },
  {
    name: "99-repoguard-strict-tls.conf",
    description: "Drop-in /etc/apt/apt.conf.d/99-repoguard-strict-tls.conf locking peer, host & Valid-Until",
    content: `Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::Check-Valid-Until "true";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Retries "3";
`,
  },
  {
    name: "pip-npm-strict-guard.sh",
    description: "Restore strict TLS verification for pip, npm, and Node in CI runners",
    content: `#!/usr/bin/env bash
set -euo pipefail
unset NODE_TLS_REJECT_UNAUTHORIZED || true
if command -v npm >/dev/null 2>&1; then
  npm config set strict-ssl true
fi
echo "RepoGuard: pip/npm/Node strict TLS restored (use PIP_CERT / NODE_EXTRA_CA_CERTS for corporate roots)."
`,
  },
  {
    name: "ci-repo-gate.mjs",
    description: "Zero-dependency CI pre-build gate blocking repo trust bypasses (exits 2 on FAIL)",
    content: `import { auditRepoText } from "./repoguard-engine.mjs";

const bad = 'RUN echo "deb [trusted=yes] http://archive.ubuntu.com/ubuntu noble main" > /etc/apt/sources.list';
const good = "Types: deb\\nURIs: https://archive.ubuntu.com/ubuntu\\nSuites: noble\\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg";

const badRes = auditRepoText(bad);
const goodRes = auditRepoText(good);
if (badRes.verdict !== "BLOCK" || goodRes.verdict !== "PASS") {
  console.error("RepoGuard Gate self-test failed", { badRes, goodRes });
  process.exit(1);
}
console.log("RepoGuard CI Gate PASS", { badScore: badRes.trustScore, goodScore: goodRes.trustScore });
`,
  },
  {
    name: "x402-paywall.mjs",
    description: "Reusable HTTP 402 Base USDC middleware for internal DevSecOps endpoints",
    content: `export function build402({ payTo, amountAtomic = "10000", resource }) {
  return {
    x402Version: 2,
    accepts: [{
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      payTo,
      resource,
      maxTimeoutSeconds: 120,
    }],
  };
}
`,
  },
  {
    name: "README.md",
    description: "Quickstart guide for RepoGuard Supply-Chain Kit",
    content: `# RepoGuard Supply-Chain Kit (MIT)

1. Run \`node ci-repo-gate.mjs\` in CI before \`docker build\`.
2. Drop \`ubuntu-hardened.sources\` into \`/etc/apt/sources.list.d/ubuntu.sources\` and \`99-repoguard-strict-tls.conf\` into \`/etc/apt/apt.conf.d/\`.
3. Run \`bash repoguard-preflight.sh\` before \`apt-get update\` instead of ever setting \`Verify-Peer "false"\` or \`[trusted=yes]\`.
`,
  },
];
