import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  SAMPLE_APT_PANIC_CONFIG,
  SAMPLE_HARDENED_DEB822,
  SAMPLE_MULTI_ECO_INSECURE,
  assertSafePublicUrl,
  auditRepoConfig,
  calculateRepoTco,
  generateHardeningPlan,
  parseInReleaseMetadata,
  probeMirrorHealth,
  scanLocalRepoWorkspace,
} from "../src/repoEngine.js";
import { KIT_FILES } from "../src/kitFiles.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";
import { routeRequest } from "../src/router.js";
import { EVM_PAYMENT_CHAINS, PAY_TO_ADDRESS, REPOGUARD_GUIDES } from "../src/config.js";

// 1. APT cert-outage panic bypasses caught cleanly
const panicRes = auditRepoConfig({ text: SAMPLE_APT_PANIC_CONFIG, sourcePath: "Dockerfile" });
assert.equal(panicRes.verdict, "BLOCK");
assert.ok(panicRes.findings.some((f) => f.ruleId === "RPO-01"));
assert.ok(panicRes.findings.some((f) => f.ruleId === "RPO-02"));
assert.ok(panicRes.findings.some((f) => f.ruleId === "RPO-03"));
assert.ok(panicRes.findings.some((f) => f.ruleId === "RPO-07"));

// 2. Multi-ecosystem insecure CI (apk --allow-untrusted, pip --trusted-host, npm strict-ssl false, dnf --nogpgcheck)
const multiRes = auditRepoConfig({ text: SAMPLE_MULTI_ECO_INSECURE, sourcePath: "Dockerfile.alpine" });
assert.equal(multiRes.verdict, "BLOCK");
assert.ok(multiRes.findings.some((f) => f.ruleId === "RPO-05"));
assert.ok(multiRes.findings.some((f) => f.ruleId === "RPO-06"));

// 3. Hardened DEB822 ubuntu.sources passes with 100/100
const cleanRes = auditRepoConfig({ text: SAMPLE_HARDENED_DEB822, sourcePath: "ubuntu.sources" });
assert.equal(cleanRes.verdict, "PASS");
assert.equal(cleanRes.trustScore, 100);

// 4. SSRF blocking + live TLS/InRelease parser + expired cert detection
await assert.rejects(() => assertSafePublicUrl("http://127.0.0.1:8080/ubuntu"), /SSRF blocked/);
await assert.rejects(() => assertSafePublicUrl("https://169.254.169.254/latest"), /SSRF blocked/);
await assert.rejects(
  () => assertSafePublicUrl("https://internal.ubuntu.example", async () => [{ address: "10.0.0.5" }]),
  /SSRF blocked/
);

const parsedRel = parseInReleaseMetadata(
  "Origin: Ubuntu\nSuite: noble\nCodename: noble\nDate: Wed, 31 Dec 2026 12:00:00 UTC\nValid-Until: Thu, 07 Jan 2027 12:00:00 UTC\n",
  Date.parse("2027-01-01T00:00:00Z")
);
assert.equal(parsedRel.found, true);
assert.equal(parsedRel.releaseExpired, false);
assert.equal(parsedRel.codename, "noble");

const expiredProbe = await probeMirrorHealth(
  { url: "https://packages.ubuntu.com/ubuntu/dists/noble/InRelease" },
  {
    nowMs: Date.parse("2027-01-01T00:00:00Z"),
    lookupFn: async () => [{ address: "91.189.91.123" }],
    tlsInspectFn: async () => ({
      authorized: false,
      authorizationError: "CERT_HAS_EXPIRED",
      subjectCN: "packages.ubuntu.com",
      issuerCN: "R11",
      validFrom: "Oct 01 00:00:00 2026 GMT",
      validTo: "Dec 30 23:59:59 2026 GMT",
    }),
    fetchTextFn: async () => ({ status: 200, text: "Suite: noble\nDate: Wed, 31 Dec 2026 12:00:00 UTC\n" }),
  }
);
assert.equal(expiredProbe.verdict, "BLOCK");
assert.equal(expiredProbe.tls.expired, true);

// 5. Hardening generator + TCO + local directory scan
const plan = generateHardeningPlan({ distro: "noble", ecosystem: "ubuntu" });
assert.ok(plan.deb822Sources.includes("Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg"));
assert.ok(plan.aptStrictConf.includes('Verify-Peer "true"'));

const tco = calculateRepoTco({ enterpriseProxyMonthlyUsd: 450, outageHoursPerQuarter: 4, engHourlyUsd: 95 });
assert.ok(tco.year1NetSavingsUsd > 6000);

const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), "repoguard-ws-"));
fs.writeFileSync(path.join(tmpWs, "Dockerfile"), SAMPLE_APT_PANIC_CONFIG);
const wsRes = scanLocalRepoWorkspace(tmpWs);
assert.equal(wsRes.verdict, "BLOCK");
assert.equal(wsRes.scannedFiles.length, 1);
fs.rmSync(tmpWs, { recursive: true, force: true });

// 6. Kit ZIP + HMAC + 5-chain EVM verification + Kit smoke check
const zip = buildZipBuffer();
assert.equal(zip.readUInt32LE(0), 0x04034b50);
const token = signKitToken({ txHash: "0x" + "e".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(token).valid, true);

const paddedTo = `0x000000000000000000000000${PAY_TO_ADDRESS.slice(2).toLowerCase()}`;
const mockReceipt = {
  status: "0x1",
  logs: [
    {
      address: EVM_PAYMENT_CHAINS.base.tokens.USDC,
      topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", paddedTo, paddedTo],
      data: "0x" + (19000000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt(mockReceipt, EVM_PAYMENT_CHAINS.base, 19).verified, true);

const kitTmp = fs.mkdtempSync(path.join(os.tmpdir(), "repoguard-kit-"));
for (const kf of KIT_FILES) fs.writeFileSync(path.join(kitTmp, kf.name), kf.content);
const kitOut = spawnSync("node", ["ci-repo-gate.mjs"], { cwd: kitTmp, encoding: "utf8" });
assert.equal(kitOut.status, 0);
assert.ok(kitOut.stdout.includes("RepoGuard CI Gate PASS"));
fs.rmSync(kitTmp, { recursive: true, force: true });

// 7. HTTP Router + 402-first + SSRF precheck + Guides + MCP
const server = http.createServer((req, res) =>
  routeRequest(req, res, {
    lookupFn: async (h) => (h.includes("internal") ? [{ address: "10.0.0.1" }] : [{ address: "91.189.91.123" }]),
    tlsInspectFn: async () => ({
      authorized: true,
      subjectCN: "archive.ubuntu.com",
      issuerCN: "R11",
      validFrom: "Dec 01 00:00:00 2026 GMT",
      validTo: "Mar 01 00:00:00 2027 GMT",
    }),
    fetchTextFn: async () => ({
      status: 200,
      text: "Suite: noble\nCodename: noble\nDate: Wed, 31 Dec 2026 12:00:00 UTC\nValid-Until: Thu, 07 Jan 2027 12:00:00 UTC\n",
    }),
  })
);
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const homeRes = await fetch(`http://127.0.0.1:${port}/`);
assert.equal(homeRes.status, 200);
const homeHtml = await homeRes.text();
assert.ok(homeHtml.includes("dashboard.psyverse.fun/tracker.js"));

for (const route of ["/api/repo/audit", "/api/repo/probe", "/api/repo/harden"]) {
  const r402 = await fetch(`http://127.0.0.1:${port}${route}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(r402.status, 402);
  assert.ok(r402.headers.get("payment-required"));
}

const r402Fixtures = await fetch(`http://127.0.0.1:${port}/api/repo/fixtures`);
assert.equal(r402Fixtures.status, 402);

// SSRF precheck blocks private target before settlement even with payment header
const fakeSig = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString("base64");
const ssrfRes = await fetch(`http://127.0.0.1:${port}/api/repo/probe`, {
  method: "POST",
  headers: { "content-type": "application/json", "payment-signature": fakeSig },
  body: JSON.stringify({ url: "http://127.0.0.1/ubuntu" }),
});
assert.equal(ssrfRes.status, 400);

for (const g of REPOGUARD_GUIDES) {
  const gRes = await fetch(`http://127.0.0.1:${port}/guides/${g.slug}`);
  assert.equal(gRes.status, 200);
}

const mcpRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
});
assert.equal(mcpRes.status, 200);
const mcpJson = await mcpRes.json();
assert.equal(mcpJson.result.tools.length, 4);
assert.ok(mcpJson.result.tools.every((t) => t.annotations?.readOnlyHint === true));

server.close();

// 8. CLI stdio roundtrip
const cliRes = spawnSync("node", ["bin/cli.mjs", "--stdio"], {
  cwd: path.resolve(path.dirname(new URL(import.meta.url).pathname), ".."),
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(cliRes.status, 0);
assert.ok(cliRes.stdout.includes("audit_package_repo_config"));

console.log("RepoGuard x402 verify.mjs: ALL TESTS PASSED");
