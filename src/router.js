import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_URL,
  PAY_TO_ADDRESS,
  PRICING,
  REPOGUARD_GUIDES,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { buildLlmsTxt, buildMcpManifest, buildOpenApiSpec, buildX402Catalog } from "./discovery.js";
import { MCP_TOOLS, handleMcpRequest } from "./mcp.js";
import { renderBadgeSvg, renderGuidePage, renderHomePage, renderReportPage } from "./pages.js";
import {
  SAMPLE_APT_PANIC_CONFIG,
  assertSafePublicUrl,
  auditRepoConfig,
  calculateRepoTco,
  generateFixtures,
  generateHardeningPlan,
  getSampleAudit,
  probeMirrorHealth,
} from "./repoEngine.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  getKitManifest,
  verifyKitToken,
  verifyOnChainStablecoinOrder,
} from "./txVerifier.js";
import {
  buildCompactPaymentHeader,
  buildPaymentRequiredBody,
  extractPaymentHeader,
  verifyAndSettleX402,
} from "./x402.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function sendRaw(req, res, statusCode, body, headers = {}) {
  res.writeHead(statusCode, corsHeaders(headers));
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  res.end(body);
}

function sendJson(req, res, statusCode, data, extraHeaders = {}) {
  sendRaw(req, res, statusCode, JSON.stringify(data, null, 2), {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
}

function sendHtml(req, res, statusCode, html) {
  sendRaw(req, res, statusCode, html, {
    "Content-Type": "text/html; charset=utf-8",
  });
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024 * 768) throw new Error("Payload too large");
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function buildSitemapXml() {
  const urls = [
    `${CANONICAL_URL}/`,
    `${CANONICAL_URL}/report`,
    ...REPOGUARD_GUIDES.map((g) => `${CANONICAL_URL}/guides/${g.slug}`),
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
    .map((u) => `  <url><loc>${u}</loc><changefreq>weekly</changefreq><priority>${u === `${CANONICAL_URL}/` ? "1.0" : "0.85"}</priority></url>`)
    .join("\n")}\n</urlset>`;
}

function send402(req, res, { amountAtomic, resourceUrl, description, bazaarMeta }) {
  const body = buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta });
  const headerVal = buildCompactPaymentHeader(body);
  sendJson(req, res, 402, body, { "PAYMENT-REQUIRED": headerVal });
}

export async function routeRequest(req, res, deps = {}) {
  const urlObj = new URL(req.url || "/", CANONICAL_URL);
  const pathname = urlObj.pathname;

  if (req.method === "OPTIONS") {
    sendRaw(req, res, 204, "");
    return;
  }

  if (pathname === "/icon.svg" && (req.method === "GET" || req.method === "HEAD")) {
    const svg = fs.readFileSync(path.join(PUBLIC_DIR, "icon.svg"), "utf8");
    sendRaw(req, res, 200, svg, { "Content-Type": "image/svg+xml; charset=utf-8" });
    return;
  }

  if (pathname === "/og.png" && (req.method === "GET" || req.method === "HEAD")) {
    const ogPath = path.join(PUBLIC_DIR, "og.png");
    if (fs.existsSync(ogPath)) {
      const buf = fs.readFileSync(ogPath);
      sendRaw(req, res, 200, buf, { "Content-Type": "image/png" });
      return;
    }
    sendRaw(req, res, 404, "Not found");
    return;
  }

  if (pathname === "/robots.txt" && (req.method === "GET" || req.method === "HEAD")) {
    sendRaw(req, res, 200, `User-agent: *\nAllow: /\nSitemap: ${CANONICAL_URL}/sitemap.xml\n`, {
      "Content-Type": "text/plain; charset=utf-8",
    });
    return;
  }

  if (pathname === "/sitemap.xml" && (req.method === "GET" || req.method === "HEAD")) {
    sendRaw(req, res, 200, buildSitemapXml(), {
      "Content-Type": "application/xml; charset=utf-8",
    });
    return;
  }

  if ((pathname === "/llms.txt" || pathname === "/skill.md") && (req.method === "GET" || req.method === "HEAD")) {
    sendRaw(req, res, 200, buildLlmsTxt(CANONICAL_URL), {
      "Content-Type": "text/markdown; charset=utf-8",
    });
    return;
  }

  if ((pathname === "/.well-known/x402" || pathname === "/.well-known/x402.json") && (req.method === "GET" || req.method === "HEAD")) {
    sendJson(req, res, 200, buildX402Catalog(CANONICAL_URL));
    return;
  }

  if ((pathname === "/.well-known/mcp.json" || pathname === "/.well-known/mcp/server-card.json") && (req.method === "GET" || req.method === "HEAD")) {
    sendJson(req, res, 200, buildMcpManifest(CANONICAL_URL));
    return;
  }

  if (pathname === "/.well-known/api-catalog" && (req.method === "GET" || req.method === "HEAD")) {
    sendJson(
      req,
      res,
      200,
      {
        linkset: [
          {
            anchor: `${CANONICAL_URL}/`,
            "service-desc": [{ href: `${CANONICAL_URL}/openapi.json`, type: "application/openapi+json" }],
            "service-doc": [{ href: `${CANONICAL_URL}/llms.txt`, type: "text/markdown" }],
          },
        ],
      },
      { "Content-Type": "application/linkset+json; charset=utf-8" }
    );
    return;
  }

  if (pathname === "/openapi.json" && (req.method === "GET" || req.method === "HEAD")) {
    sendJson(req, res, 200, buildOpenApiSpec(CANONICAL_URL));
    return;
  }

  if (pathname === "/api/health" && (req.method === "GET" || req.method === "HEAD")) {
    sendJson(req, res, 200, {
      ok: true,
      service: SERVICE_NAME,
      serviceId: SERVICE_ID,
      version: SERVICE_VERSION,
      canonicalUrl: CANONICAL_URL,
      payTo: PAY_TO_ADDRESS,
      network: "eip155:8453",
      pricing: PRICING,
      mcpTools: MCP_TOOLS.length,
      kit: getKitManifest(),
    });
    return;
  }

  if (pathname === "/api/sample/audit" && (req.method === "GET" || req.method === "HEAD")) {
    const scenario = urlObj.searchParams.get("scenario") || "apt_cert_panic_bypass";
    sendJson(req, res, 200, getSampleAudit(scenario));
    return;
  }

  if (pathname === "/api/public/audit" && req.method === "POST") {
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(req, res, 400, { ok: false, error: err.message });
      return;
    }
    sendJson(req, res, 200, auditRepoConfig({ ...body, text: body.text || SAMPLE_APT_PANIC_CONFIG }));
    return;
  }

  if (pathname === "/api/public/probe" && req.method === "POST") {
    let body = {};
    try {
      body = await readJsonBody(req);
      const out = await probeMirrorHealth(body, deps);
      sendJson(req, res, 200, out);
    } catch (err) {
      sendJson(req, res, 400, { ok: false, error: err.message });
    }
    return;
  }

  if (pathname === "/api/public/harden" && req.method === "POST") {
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(req, res, 400, { ok: false, error: err.message });
      return;
    }
    const plan = generateHardeningPlan(body);
    const tco = calculateRepoTco(body);
    sendJson(req, res, 200, { ...plan, tco });
    return;
  }

  if (pathname === "/api/repo/audit" && (req.method === "POST" || req.method === "GET")) {
    const resourceUrl = `${CANONICAL_URL}/api/repo/audit`;
    const description = "10-rule APT/Docker/pip/npm trust-bypass audit (RPO-01..RPO-10) ($0.01 Base USDC)";
    const payHeader = extractPaymentHeader(req);
    if (!payHeader) {
      send402(req, res, {
        amountAtomic: PRICING.auditAtomic,
        resourceUrl,
        description,
        bazaarMeta: {
          method: "POST",
          bodyParams: { text: SAMPLE_APT_PANIC_CONFIG, sourcePath: "Dockerfile" },
          requiredParams: [],
        },
      });
      return;
    }
    let body = {};
    if (req.method === "POST") {
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(req, res, 400, { ok: false, error: err.message });
        return;
      }
    }
    const settle = await verifyAndSettleX402({
      req,
      amountAtomic: PRICING.auditAtomic,
      resourceUrl,
      description,
      fetchFn: deps.fetchFn,
    });
    if (!settle.paid) {
      send402(req, res, { amountAtomic: PRICING.auditAtomic, resourceUrl, description });
      return;
    }
    const out = auditRepoConfig({ ...body, text: body.text || SAMPLE_APT_PANIC_CONFIG });
    sendJson(req, res, 200, { ...out, settlement: settle.settleData }, {
      "PAYMENT-RESPONSE": settle.paymentResponseHeader,
      "X-PAYMENT-RESPONSE": settle.paymentResponseHeader,
    });
    return;
  }

  if (pathname === "/api/repo/probe" && (req.method === "POST" || req.method === "GET")) {
    const resourceUrl = `${CANONICAL_URL}/api/repo/probe`;
    const description = "SSRF-safe live TLS leaf cert expiry & APT InRelease Valid-Until probe ($0.01 Base USDC)";
    const payHeader = extractPaymentHeader(req);
    if (!payHeader) {
      send402(req, res, {
        amountAtomic: PRICING.probeAtomic,
        resourceUrl,
        description,
        bazaarMeta: {
          method: "POST",
          bodyParams: { url: "https://archive.ubuntu.com/ubuntu/dists/noble/InRelease", checkInRelease: true },
          requiredParams: ["url"],
        },
      });
      return;
    }
    let body = {};
    if (req.method === "POST") {
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(req, res, 400, { ok: false, error: err.message });
        return;
      }
    }
    const targetUrl = body.url || urlObj.searchParams.get("url") || "https://archive.ubuntu.com/ubuntu/dists/noble/InRelease";
    const settle = await verifyAndSettleX402({
      req,
      amountAtomic: PRICING.probeAtomic,
      resourceUrl,
      description,
      preVerifyFn: async () => {
        try {
          await assertSafePublicUrl(targetUrl, deps.lookupFn);
          return { ok: true };
        } catch (err) {
          return { ok: false, error: err.message };
        }
      },
      fetchFn: deps.fetchFn,
    });
    if (settle.precheckError) {
      sendJson(req, res, 400, { ok: false, error: settle.precheckError });
      return;
    }
    if (!settle.paid) {
      send402(req, res, { amountAtomic: PRICING.probeAtomic, resourceUrl, description });
      return;
    }
    const out = await probeMirrorHealth({ url: targetUrl, checkInRelease: body.checkInRelease !== false }, deps);
    sendJson(req, res, 200, { ...out, settlement: settle.settleData }, {
      "PAYMENT-RESPONSE": settle.paymentResponseHeader,
      "X-PAYMENT-RESPONSE": settle.paymentResponseHeader,
    });
    return;
  }

  if (pathname === "/api/repo/harden" && (req.method === "POST" || req.method === "GET")) {
    const resourceUrl = `${CANONICAL_URL}/api/repo/harden`;
    const description = "Generate scoped DEB822 Signed-By sources, strict apt.conf & TLS preflight ($0.01 Base USDC)";
    const payHeader = extractPaymentHeader(req);
    if (!payHeader) {
      send402(req, res, {
        amountAtomic: PRICING.hardenAtomic,
        resourceUrl,
        description,
        bazaarMeta: {
          method: "POST",
          bodyParams: { distro: "noble", ecosystem: "ubuntu" },
          requiredParams: [],
        },
      });
      return;
    }
    let body = {};
    if (req.method === "POST") {
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(req, res, 400, { ok: false, error: err.message });
        return;
      }
    }
    const settle = await verifyAndSettleX402({
      req,
      amountAtomic: PRICING.hardenAtomic,
      resourceUrl,
      description,
      fetchFn: deps.fetchFn,
    });
    if (!settle.paid) {
      send402(req, res, { amountAtomic: PRICING.hardenAtomic, resourceUrl, description });
      return;
    }
    const out = generateHardeningPlan(body);
    sendJson(req, res, 200, { ...out, settlement: settle.settleData }, {
      "PAYMENT-RESPONSE": settle.paymentResponseHeader,
      "X-PAYMENT-RESPONSE": settle.paymentResponseHeader,
    });
    return;
  }

  if (pathname === "/api/repo/fixtures" && req.method === "GET") {
    const resourceUrl = `${CANONICAL_URL}/api/repo/fixtures`;
    const description = "Calibrated APT cert-outage panic bypass & hardened DEB822 fixtures ($0.01 Base USDC)";
    const payHeader = extractPaymentHeader(req);
    if (!payHeader) {
      send402(req, res, {
        amountAtomic: PRICING.fixturesAtomic,
        resourceUrl,
        description,
        bazaarMeta: {
          method: "GET",
          queryParams: { scenario: "all" },
          requiredParams: [],
        },
      });
      return;
    }
    const settle = await verifyAndSettleX402({
      req,
      amountAtomic: PRICING.fixturesAtomic,
      resourceUrl,
      description,
      fetchFn: deps.fetchFn,
    });
    if (!settle.paid) {
      send402(req, res, { amountAtomic: PRICING.fixturesAtomic, resourceUrl, description });
      return;
    }
    const scenario = urlObj.searchParams.get("scenario") || "all";
    sendJson(req, res, 200, { ...generateFixtures(scenario), settlement: settle.settleData }, {
      "PAYMENT-RESPONSE": settle.paymentResponseHeader,
      "X-PAYMENT-RESPONSE": settle.paymentResponseHeader,
    });
    return;
  }

  if (pathname === "/api/kit/manifest" && (req.method === "GET" || req.method === "HEAD")) {
    sendJson(req, res, 200, getKitManifest());
    return;
  }

  if (pathname === "/api/kit/verify-tx" && req.method === "POST") {
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(req, res, 400, { verified: false, reason: err.message });
      return;
    }
    const out = await verifyOnChainStablecoinOrder({
      chain: body.chain,
      txHash: body.txHash,
      fetchFn: deps.fetchFn,
    });
    sendJson(req, res, out.verified ? 200 : 400, out);
    return;
  }

  if (pathname === "/api/kit/download" && (req.method === "GET" || req.method === "HEAD")) {
    if (urlObj.searchParams.get("sample") === "1") {
      const buf = buildSampleZipBuffer();
      sendRaw(req, res, 200, buf, {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="repoguard-sample-kit.zip"',
      });
      return;
    }
    const token = urlObj.searchParams.get("token");
    const check = verifyKitToken(token);
    if (!check.valid) {
      sendJson(req, res, 402, {
        ok: false,
        error: check.reason,
        message: `Verify a >=$${PRICING.kitUsd} USDC/USDT transfer via POST /api/kit/verify-tx first.`,
      });
      return;
    }
    const buf = buildZipBuffer();
    sendRaw(req, res, 200, buf, {
      "Content-Type": "application/zip",
      "Content-Disposition": 'attachment; filename="repoguard-supply-kit-v1.0.zip"',
    });
    return;
  }

  if (pathname === "/mcp") {
    if (req.method === "GET" || req.method === "HEAD") {
      sendJson(req, res, 200, buildMcpManifest(CANONICAL_URL));
      return;
    }
    if (req.method === "POST") {
      let rpc;
      try {
        rpc = await readJsonBody(req);
      } catch (err) {
        sendJson(req, res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } });
        return;
      }
      const reply = await handleMcpRequest(rpc, req, deps);
      if (reply === null) {
        sendRaw(req, res, 202, "");
        return;
      }
      sendJson(req, res, 200, reply);
      return;
    }
  }

  if (pathname === "/badge.svg" && (req.method === "GET" || req.method === "HEAD")) {
    const score = Number(urlObj.searchParams.get("score") || 95);
    const verdict = urlObj.searchParams.get("verdict") || "PASS";
    sendRaw(req, res, 200, renderBadgeSvg({ score, verdict }), { "Content-Type": "image/svg+xml; charset=utf-8" });
    return;
  }

  if (pathname === "/report" && (req.method === "GET" || req.method === "HEAD")) {
    const scenario = urlObj.searchParams.get("scenario") || "apt_cert_panic_bypass";
    const report = getSampleAudit(scenario);
    sendHtml(req, res, 200, renderReportPage({ report, target: report.sourcePath || scenario }));
    return;
  }

  if (pathname.startsWith("/guides/") && (req.method === "GET" || req.method === "HEAD")) {
    const slug = pathname.replace(/^\/guides\//, "").replace(/\/+$/, "");
    const guide = REPOGUARD_GUIDES.find((g) => g.slug === slug);
    if (guide) {
      sendHtml(req, res, 200, renderGuidePage(guide));
      return;
    }
  }

  if (pathname === "/" && (req.method === "GET" || req.method === "HEAD")) {
    sendHtml(req, res, 200, renderHomePage());
    return;
  }

  sendJson(req, res, 404, { ok: false, error: "Not found", pathname });
}
