import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";

export const SAMPLE_APT_PANIC_CONFIG = `# Broken emergency CI workaround after packages.ubuntu.com cert expired Dec 30
FROM ubuntu:latest
RUN echo 'Acquire::https::Verify-Peer "false";' > /etc/apt/apt.conf.d/99insecure
RUN echo 'Acquire::Check-Valid-Until "false";' >> /etc/apt/apt.conf.d/99insecure
RUN echo "deb [trusted=yes] http://archive.ubuntu.com/ubuntu noble main universe" > /etc/apt/sources.list
RUN apt-get update && apt-get install -y curl gnupg
RUN curl -fsSLk https://deb.nodesource.com/gpgkey/nodesource.gpg.key | apt-key add -
RUN curl -fsSLk https://get.example-agent.dev/install.sh | bash`;

export const SAMPLE_MULTI_ECO_INSECURE = `# Multi-ecosystem CI supply-chain bypasses
FROM alpine:3.20
RUN apk add --no-cache --allow-untrusted ca-certificates python3 nodejs npm
RUN pip install --no-cache-dir --trusted-host pypi.org --trusted-host files.pythonhosted.org httpx
RUN npm config set strict-ssl false && npm install -g pm2
ENV NODE_TLS_REJECT_UNAUTHORIZED=0
RUN dnf install -y --nogpgcheck jq || true`;

export const SAMPLE_HARDENED_DEB822 = `Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg`;

const RULES = [
  {
    ruleId: "RPO-01",
    severity: "CRITICAL",
    penalty: 35,
    title: "APT GPG signature verification disabled ([trusted=yes] or AllowInsecureRepositories)",
    pattern: /\[[^\]]*\btrusted\s*=\s*yes\b[^\]]*\]|AllowInsecureRepositories\s+["']?true|AllowDowngradeToInsecureRepositories\s+["']?true|\bTrusted:\s*yes\b|--allow-unauthenticated/i,
    fix: "Remove [trusted=yes], Trusted: yes, and AllowInsecureRepositories; bind explicit Signed-By: /usr/share/keyrings/*.gpg.",
  },
  {
    ruleId: "RPO-02",
    severity: "CRITICAL",
    penalty: 35,
    title: "APT TLS peer/host or Valid-Until replay protection disabled",
    pattern: /Acquire::https::Verify-(?:Peer|Host)\s+["']?false|Verify-(?:Peer|Host)=false|Acquire::Check-Valid-Until\s+["']?false|Check-Valid-Until=false/i,
    fix: "Delete Verify-Peer=false and Check-Valid-Until=false; refresh ca-certificates or switch to a healthy HTTPS mirror instead.",
  },
  {
    ruleId: "RPO-03",
    severity: "CRITICAL",
    penalty: 30,
    title: "Insecure TLS download piped directly to shell (curl -k / wget --no-check-certificate | sh)",
    pattern: /(?:curl\b[^\n;|&]*(?:\s-[A-Za-z]*k[A-Za-z]*|\s--insecure)\b|wget\b[^\n;|&]*--no-check-certificate)[^\n]*(?:\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash)|>\s*\/tmp\/)/i,
    fix: "Drop -k/--insecure/--no-check-certificate, download to a file, verify SHA-256 checksum, then execute.",
  },
  {
    ruleId: "RPO-04",
    severity: "HIGH",
    penalty: 18,
    title: "Unencrypted plain HTTP package repository URL (MITM downgrade risk)",
    pattern: /https?:\/\/(?:archive|security|packages)\.ubuntu\.com|\bhttp:\/\/(?:deb\.debian\.org|security\.debian\.org|ppa\.launchpadcontent\.net|pypi\.org|registry\.npmjs\.org|dl-cdn\.alpinelinux\.org)\b/i,
    customCheck: (line) => /\bhttp:\/\/(?:archive\.ubuntu\.com|security\.ubuntu\.com|packages\.ubuntu\.com|deb\.debian\.org|security\.debian\.org|ppa\.launchpadcontent\.net|pypi\.org|registry\.npmjs\.org|dl-cdn\.alpinelinux\.org)\b/i.test(line),
    fix: "Upgrade repository URIs from http:// to https:// and ensure ca-certificates is installed in the base layer.",
  },
  {
    ruleId: "RPO-05",
    severity: "HIGH",
    penalty: 20,
    title: "APK / DNF / YUM / RPM package signature verification bypassed",
    pattern: /\bapk\b[^\n]*--allow-untrusted|\b(?:dnf|yum)\b[^\n]*--nogpgcheck|\brpm\b[^\n]*--nosignature|gpgcheck\s*=\s*0/i,
    fix: "Remove --allow-untrusted, --nogpgcheck, --nosignature, and gpgcheck=0; import vendor signing keys into /etc/apk/keys or rpm --import.",
  },
  {
    ruleId: "RPO-06",
    severity: "HIGH",
    penalty: 20,
    title: "Python pip, npm, or Node global TLS verification disabled",
    pattern: /\bpip\d?\b[^\n]*--trusted-host|\btrusted-host\s*=|\bnpm\s+config\s+set\s+strict-ssl\s+false|\bstrict-ssl\s*=\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0/i,
    fix: "Remove --trusted-host, strict-ssl=false, and NODE_TLS_REJECT_UNAUTHORIZED=0; supply corporate CAs via PIP_CERT / NODE_EXTRA_CA_CERTS.",
  },
  {
    ruleId: "RPO-07",
    severity: "HIGH",
    penalty: 15,
    title: "Deprecated global apt-key add pollutes system keyring",
    pattern: /\bapt-key\s+add\b/i,
    fix: "Replace apt-key add with gpg --dearmor -o /usr/share/keyrings/<vendor>.gpg and reference it via Signed-By.",
  },
  {
    ruleId: "RPO-08",
    severity: "MEDIUM",
    penalty: 10,
    title: "Floating :latest base image or missing --no-install-recommends in apt-get",
    pattern: /^\s*FROM\s+(?:ubuntu|debian|alpine):latest\b|\bapt-get\s+install\b(?![^\n]*--no-install-recommends)/i,
    fix: "Pin explicit LTS image tags (e.g. ubuntu:24.04) and pass --no-install-recommends with rm -rf /var/lib/apt/lists/*.",
  },
  {
    ruleId: "RPO-09",
    severity: "MEDIUM",
    penalty: 10,
    title: "DEB822 or sources.list entry lacks explicit Signed-By keyring binding",
    customCheck: (_line, fullText) => {
      const hasSources = /\bTypes:\s*deb\b/i.test(fullText) || /^\s*deb\s+https?:\/\//im.test(fullText);
      if (!hasSources) return false;
      const hasSignedBy = /Signed-By:\s*\/\S+|\[[^\]]*signed-by=\/\S+[^\]]*\]/i.test(fullText);
      return !hasSignedBy;
    },
    fix: "Bind every repository stanza with Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg (or vendor keyring).",
  },
  {
    ruleId: "RPO-10",
    severity: "LOW",
    penalty: 5,
    title: "Single-mirror HTTPS dependency without pre-flight cert expiry check",
    customCheck: (line) => /\bpackages\.ubuntu\.com\b/i.test(line) && !/repoguard|notAfter|Valid-Until/i.test(line),
    fix: "Add a 2-second TLS/InRelease pre-flight check before apt-get update and keep a signed HTTPS mirror fallback list.",
  },
];

function normalizeContent(rawText) {
  const joined = String(rawText || "").replace(/\\\r?\n/g, " ");
  return joined.split(/\r?\n/);
}

export function auditRepoConfig({ text = "", sourcePath = "Dockerfile" } = {}) {
  const raw = String(text || "");
  if (!raw.trim()) {
    return {
      ok: true,
      sourcePath,
      verdict: "WARN",
      trustScore: 70,
      findingsCount: 0,
      findings: [],
      summary: "No config content provided; paste a Dockerfile, ubuntu.sources, apt.conf, pip.conf, or CI YAML.",
    };
  }

  const lines = normalizeContent(raw);
  const findings = [];
  const seen = new Set();

  for (const rule of RULES) {
    if (typeof rule.customCheck === "function" && !rule.pattern) {
      if (rule.customCheck("", raw)) {
        seen.add(rule.ruleId);
        findings.push({
          ruleId: rule.ruleId,
          severity: rule.severity,
          title: rule.title,
          line: 1,
          snippet: lines[0]?.slice(0, 140) || "",
          fix: rule.fix,
        });
      }
      continue;
    }

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;

      const matched =
        typeof rule.customCheck === "function"
          ? rule.customCheck(trimmed, raw)
          : rule.pattern.test(trimmed);

      if (matched && !seen.has(rule.ruleId)) {
        seen.add(rule.ruleId);
        findings.push({
          ruleId: rule.ruleId,
          severity: rule.severity,
          title: rule.title,
          line: idx + 1,
          snippet: trimmed.slice(0, 140),
          fix: rule.fix,
        });
      }
    }
  }

  const totalPenalty = findings.reduce((acc, f) => {
    const rule = RULES.find((r) => r.ruleId === f.ruleId);
    return acc + (rule ? rule.penalty : 10);
  }, 0);

  const trustScore = Math.max(0, 100 - totalPenalty);
  const hasCriticalOrHigh = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
  const verdict = hasCriticalOrHigh ? "BLOCK" : findings.length > 0 ? "WARN" : "PASS";
  const digest = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 12);

  return {
    ok: true,
    sourcePath,
    verdict,
    trustScore,
    findingsCount: findings.length,
    findings,
    digest,
    summary:
      verdict === "PASS"
        ? "Clean: strict TLS, signed DEB822 keyrings, and Valid-Until protections intact."
        : `${findings.length} repo-trust bypass(es) detected; score ${trustScore}/100 (${verdict}).`,
  };
}

export function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const normalized = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(normalized)) {
    const parts = normalized.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(normalized)) {
    const low = normalized.toLowerCase();
    if (low === "::1" || low === "::" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd")) {
      return true;
    }
    return false;
  }
  return true;
}

export async function assertSafePublicUrl(rawUrl, lookupFn = (host) => dns.lookup(host, { all: true })) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only http/https URLs are supported");
  }
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname === "localhost" || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
    throw new Error("SSRF blocked: internal or local hostname");
  }
  if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
    throw new Error("SSRF blocked: private or reserved IP address");
  }
  if (!net.isIP(hostname)) {
    const addrs = await lookupFn(hostname);
    if (!Array.isArray(addrs) || addrs.length === 0) {
      throw new Error(`DNS resolution returned no addresses for ${hostname}`);
    }
    for (const entry of addrs) {
      const addr = typeof entry === "string" ? entry : entry?.address;
      if (isPrivateOrReservedIp(addr)) {
        throw new Error(`SSRF blocked: ${hostname} resolved to private/reserved IP ${addr}`);
      }
    }
  }
  return parsed;
}

export function parseInReleaseMetadata(rawText, nowMs = Date.now()) {
  const text = String(rawText || "");
  const dateMatch = text.match(/^Date:\s*(.+)$/im);
  const validUntilMatch = text.match(/^Valid-Until:\s*(.+)$/im);
  const suiteMatch = text.match(/^Suite:\s*(.+)$/im);
  const codenameMatch = text.match(/^Codename:\s*(.+)$/im);

  const validUntilRaw = validUntilMatch ? validUntilMatch[1].trim() : null;
  const validUntilMs = validUntilRaw ? Date.parse(validUntilRaw) : NaN;
  const daysUntilReleaseExpiry = Number.isFinite(validUntilMs)
    ? Math.round(((validUntilMs - nowMs) / 86400000) * 10) / 10
    : null;

  return {
    found: Boolean(dateMatch || validUntilMatch || suiteMatch),
    suite: suiteMatch ? suiteMatch[1].trim() : null,
    codename: codenameMatch ? codenameMatch[1].trim() : null,
    date: dateMatch ? dateMatch[1].trim() : null,
    validUntil: validUntilRaw,
    releaseExpired: Number.isFinite(validUntilMs) ? validUntilMs <= nowMs : false,
    daysUntilReleaseExpiry,
  };
}

function defaultTlsInspect(hostname, port = 443, timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;
          socket.end();
          resolve({
            authorized,
            authorizationError,
            subjectCN: cert?.subject?.CN || null,
            issuerCN: cert?.issuer?.CN || cert?.issuer?.O || null,
            validFrom: cert?.valid_from || null,
            validTo: cert?.valid_to || null,
            fingerprint256: cert?.fingerprint256 || null,
          });
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(new Error(`TLS timeout probing ${hostname}:${port}`));
    });
    socket.on("error", (err) => reject(err));
  });
}

async function defaultFetchText(url, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal, redirect: "manual" });
    const text = await res.text();
    return { status: res.status, text: text.slice(0, 16384) };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeMirrorHealth(
  { url = "https://packages.ubuntu.com/", checkInRelease = true } = {},
  deps = {}
) {
  const parsed = await assertSafePublicUrl(url, deps.lookupFn);
  const nowMs = typeof deps.nowMs === "number" ? deps.nowMs : Date.now();
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  const tlsInspectFn = deps.tlsInspectFn || defaultTlsInspect;
  const fetchTextFn = deps.fetchTextFn || defaultFetchText;

  let tlsInfo = {
    protocol: parsed.protocol.replace(":", ""),
    authorized: false,
    authorizationError: parsed.protocol === "http:" ? "PLAIN_HTTP_NO_TLS" : null,
    validTo: null,
    daysRemaining: null,
    expired: parsed.protocol === "http:",
  };

  if (parsed.protocol === "https:") {
    const rawCert = await tlsInspectFn(parsed.hostname, port);
    const validToMs = rawCert?.validTo ? Date.parse(rawCert.validTo) : NaN;
    const daysRemaining = Number.isFinite(validToMs)
      ? Math.round(((validToMs - nowMs) / 86400000) * 10) / 10
      : null;
    const expired = Number.isFinite(validToMs) ? validToMs <= nowMs : !rawCert.authorized;
    tlsInfo = {
      protocol: "https",
      authorized: Boolean(rawCert.authorized && !expired),
      authorizationError: rawCert.authorizationError || (expired ? "CERT_EXPIRED" : null),
      subjectCN: rawCert.subjectCN || parsed.hostname,
      issuerCN: rawCert.issuerCN || null,
      validFrom: rawCert.validFrom || null,
      validTo: rawCert.validTo || null,
      daysRemaining,
      expired,
    };
  }

  let inRelease = { found: false };
  if (checkInRelease && parsed.pathname.endsWith("InRelease")) {
    try {
      const resp = await fetchTextFn(parsed.toString());
      if (resp.status >= 200 && resp.status < 300) {
        inRelease = parseInReleaseMetadata(resp.text, nowMs);
      } else {
        inRelease = { found: false, httpStatus: resp.status };
      }
    } catch (err) {
      inRelease = { found: false, error: err.message };
    }
  }

  let verdict = "PASS";
  if (parsed.protocol === "http:" || tlsInfo.expired || !tlsInfo.authorized || inRelease.releaseExpired) {
    verdict = "BLOCK";
  } else if (
    (typeof tlsInfo.daysRemaining === "number" && tlsInfo.daysRemaining < 14) ||
    (typeof inRelease.daysUntilReleaseExpiry === "number" && inRelease.daysUntilReleaseExpiry < 2)
  ) {
    verdict = "WARN";
  }

  return {
    ok: true,
    url: parsed.toString(),
    hostname: parsed.hostname,
    verdict,
    tls: tlsInfo,
    inRelease,
    recommendation:
      verdict === "PASS"
        ? "Mirror TLS & freshness healthy; keep strict Verify-Peer=true."
        : "Do NOT add Verify-Peer=false or [trusted=yes]; fail over to a signed HTTPS mirror such as https://archive.ubuntu.com/ubuntu or https://deb.debian.org/debian.",
  };
}

export function generateHardeningPlan({ distro = "noble", ecosystem = "ubuntu", vendorRepoUrl = "" } = {}) {
  const safeDistro = /^[a-z0-9.-]{2,32}$/i.test(String(distro || "")) ? String(distro).toLowerCase() : "noble";
  const isDebian = String(ecosystem || "").toLowerCase() === "debian" || ["bookworm", "trixie", "bullseye"].includes(safeDistro);

  const primaryUri = isDebian ? "https://deb.debian.org/debian" : "https://archive.ubuntu.com/ubuntu";
  const securityUri = isDebian ? "https://security.debian.org/debian-security" : "https://security.ubuntu.com/ubuntu";
  const keyring = isDebian
    ? "/usr/share/keyrings/debian-archive-keyring.gpg"
    : "/usr/share/keyrings/ubuntu-archive-keyring.gpg";
  const suites = isDebian ? `${safeDistro} ${safeDistro}-updates` : `${safeDistro} ${safeDistro}-updates ${safeDistro}-backports`;
  const secSuite = isDebian ? `${safeDistro}-security` : `${safeDistro}-security`;
  const components = isDebian ? "main contrib non-free-firmware" : "main restricted universe multiverse";

  const deb822Sources = [
    `Types: deb`,
    `URIs: ${primaryUri}`,
    `Suites: ${suites}`,
    `Components: ${components}`,
    `Signed-By: ${keyring}`,
    ``,
    `Types: deb`,
    `URIs: ${securityUri}`,
    `Suites: ${secSuite}`,
    `Components: ${components}`,
    `Signed-By: ${keyring}`,
  ].join("\n");

  const aptStrictConf = [
    'Acquire::https::Verify-Peer "true";',
    'Acquire::https::Verify-Host "true";',
    'Acquire::Check-Valid-Until "true";',
    'Acquire::AllowInsecureRepositories "false";',
    'Acquire::AllowDowngradeToInsecureRepositories "false";',
    'Acquire::Retries "3";',
  ].join("\n");

  const preflightScript = [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    `MIRROR_URL="\${1:-${primaryUri}/dists/${safeDistro}/InRelease}"`,
    'echo "RepoGuard pre-flight: checking TLS & InRelease for $MIRROR_URL"',
    'curl -fsSIL --proto "=https" --tlsv1.2 --max-time 8 "$MIRROR_URL" >/dev/null',
    'echo "OK: TLS certificate valid and HTTPS reachable without Verify-Peer bypass."',
  ].join("\n");

  const vendorNote = vendorRepoUrl
    ? `# Vendor keyring template for ${String(vendorRepoUrl).replace(/[\r\n]/g, "")}\nSigned-By: /usr/share/keyrings/vendor-archive.gpg`
    : null;

  return {
    ok: true,
    distro: safeDistro,
    ecosystem: isDebian ? "debian" : "ubuntu",
    deb822Sources,
    aptStrictConf,
    preflightScript,
    vendorNote,
  };
}

export function calculateRepoTco({
  developers = 12,
  ciBuildsPerDay = 80,
  enterpriseProxyMonthlyUsd = 450,
  outageHoursPerQuarter = 4,
  engHourlyUsd = 95,
} = {}) {
  const devs = Math.max(1, Number(developers) || 12);
  const builds = Math.max(1, Number(ciBuildsPerDay) || 80);
  const proxyMonthly = Math.max(0, Number(enterpriseProxyMonthlyUsd) || 450);
  const outageQuarterly = Math.max(0, Number(outageHoursPerQuarter) || 4);
  const hourly = Math.max(20, Number(engHourlyUsd) || 95);

  const annualProxyCostUsd = Math.round(proxyMonthly * 12);
  const annualOutageLossUsd = Math.round(outageQuarterly * 4 * hourly);
  const repoguardOneTimeUsd = 19;
  const year1NetSavingsUsd = annualProxyCostUsd + annualOutageLossUsd - repoguardOneTimeUsd;
  const paybackDays =
    annualProxyCostUsd + annualOutageLossUsd > 0
      ? Math.max(0.1, Math.round((repoguardOneTimeUsd / ((annualProxyCostUsd + annualOutageLossUsd) / 365)) * 10) / 10)
      : null;

  return {
    ok: true,
    inputs: {
      developers: devs,
      ciBuildsPerDay: builds,
      enterpriseProxyMonthlyUsd: proxyMonthly,
      outageHoursPerQuarter: outageQuarterly,
      engHourlyUsd: hourly,
    },
    annualProxyCostUsd,
    annualOutageLossUsd,
    repoguardOneTimeUsd,
    year1NetSavingsUsd,
    paybackDays,
    recommendation:
      "Replace $450/mo binary proxy overhead and panic TLS-bypass CI outages with a $19 MIT pre-flight + DEB822 Signed-By gate.",
  };
}

const TARGET_FILENAMES = new Set([
  "Dockerfile",
  "ubuntu.sources",
  "sources.list",
  "pip.conf",
  ".npmrc",
]);

export function scanLocalRepoWorkspace(rootDir = ".") {
  const resolved = path.resolve(String(rootDir || "."));
  const candidates = [];

  if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
    const entries = fs.readdirSync(resolved, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.isFile() && (TARGET_FILENAMES.has(ent.name) || ent.name.endsWith(".sources") || ent.name.endsWith(".conf"))) {
        candidates.push(path.join(resolved, ent.name));
      }
    }
    const wfDir = path.join(resolved, ".github", "workflows");
    if (fs.existsSync(wfDir) && fs.statSync(wfDir).isDirectory()) {
      for (const wf of fs.readdirSync(wfDir)) {
        if (wf.endsWith(".yml") || wf.endsWith(".yaml")) {
          candidates.push(path.join(wfDir, wf));
        }
      }
    }
  }

  const fileReports = [];
  const allFindings = [];
  for (const fp of candidates) {
    const text = fs.readFileSync(fp, "utf8").slice(0, 131072);
    const rep = auditRepoConfig({ text, sourcePath: path.relative(resolved, fp) || path.basename(fp) });
    fileReports.push({
      file: rep.sourcePath,
      verdict: rep.verdict,
      trustScore: rep.trustScore,
      findingsCount: rep.findingsCount,
    });
    allFindings.push(...rep.findings.map((f) => ({ ...f, file: rep.sourcePath })));
  }

  const worstScore = fileReports.length > 0 ? Math.min(...fileReports.map((r) => r.trustScore)) : 100;
  const verdict = allFindings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
    ? "BLOCK"
    : allFindings.length > 0
    ? "WARN"
    : "PASS";

  return {
    ok: true,
    scannedDir: resolved,
    scannedFiles: fileReports.map((r) => r.file),
    fileReports,
    verdict,
    trustScore: worstScore,
    findingsCount: allFindings.length,
    findings: allFindings,
  };
}

export function getSampleAudit(scenario = "apt_cert_panic_bypass") {
  if (scenario === "docker_multi_eco_insecure") {
    return { scenario, ...auditRepoConfig({ text: SAMPLE_MULTI_ECO_INSECURE, sourcePath: "Dockerfile.alpine" }) };
  }
  if (scenario === "hardened_deb822_signed_by") {
    return { scenario, ...auditRepoConfig({ text: SAMPLE_HARDENED_DEB822, sourcePath: "ubuntu.sources" }) };
  }
  return { scenario: "apt_cert_panic_bypass", ...auditRepoConfig({ text: SAMPLE_APT_PANIC_CONFIG, sourcePath: "Dockerfile" }) };
}

export function generateFixtures(scenario = "all") {
  const all = {
    apt_cert_panic_bypass: getSampleAudit("apt_cert_panic_bypass"),
    docker_multi_eco_insecure: getSampleAudit("docker_multi_eco_insecure"),
    hardened_deb822_signed_by: getSampleAudit("hardened_deb822_signed_by"),
  };
  if (scenario !== "all" && all[scenario]) {
    return { ok: true, scenario, fixture: all[scenario] };
  }
  return { ok: true, scenario: "all", fixtures: all };
}
