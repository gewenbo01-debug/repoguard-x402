import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  REPOGUARD_GUIDES,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  SAMPLE_APT_PANIC_CONFIG,
  generateHardeningPlan,
  getSampleAudit,
} from "./repoEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      maxAmountRequired: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      resource: resourceUrl,
      description,
      mimeType: "application/json",
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/repo/audit`,
      pricing: "$0.01 USDC (Base)",
      description:
        "10-rule APT/Docker/pip/npm package-repo trust-bypass audit (RPO-01..RPO-10: trusted=yes, Verify-Peer=false, http:// mirrors, apt-key) ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAtomic,
        "Package-Repo & CI Trust-Bypass Audit ($0.01 Base USDC)",
        `${baseUrl}/api/repo/audit`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/repo/probe`,
      pricing: "$0.01 USDC (Base)",
      description:
        "SSRF-safe live TLS leaf certificate expiry + APT InRelease Valid-Until mirror freshness probe ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.probeAtomic,
        "SSRF-Safe Live Package Mirror TLS & InRelease Probe ($0.01 Base USDC)",
        `${baseUrl}/api/repo/probe`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/repo/harden`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Generate scoped DEB822 ubuntu.sources with Signed-By keyring, strict apt.conf & TLS preflight script ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenAtomic,
        "DEB822 Signed-By & Strict APT Hardening Plan ($0.01 Base USDC)",
        `${baseUrl}/api/repo/harden`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/repo/fixtures`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Calibrated APT cert-outage panic bypass, multi-ecosystem insecure CI & hardened DEB822 test fixtures ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated Package-Repo Supply-Chain Fixtures ($0.01 Base USDC)",
        `${baseUrl}/api/repo/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Package-Repo TLS Expiry, APT Trust-Bypass & DEB822 Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/audit`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Audit APT/Docker/pip/npm package-repo trust bypasses, probe live mirror TLS cert & InRelease Valid-Until expiry, and generate DEB822 Signed-By configs via x402 ($0.01), MCP & CLI.",
    url: baseUrl,
    mcpEndpoint: `${baseUrl}/mcp`,
    transport: "streamable-http",
    repository: GITHUB_REPO_URL,
    paymentPortal: PAYMENT_PORTAL,
    payTo: PAY_TO_ADDRESS,
    hub: HUB_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sample = getSampleAudit("apt_cert_panic_bypass");
  const hardenSample = generateHardeningPlan({ distro: "noble", ecosystem: "ubuntu" });

  return {
    openapi: "3.1.0",
    info: {
      title: `${SERVICE_NAME} API`,
      version: SERVICE_VERSION,
      description:
        "10-rule APT/Docker/pip/npm supply-chain auditor (RPO-01..RPO-10), SSRF-safe live TLS + InRelease Valid-Until mirror probe, and DEB822 Signed-By hardening generator.",
      "x-guidance":
        "Use free GET /api/sample/audit for calibrated demos. Call POST /api/repo/audit, /api/repo/probe, /api/repo/harden, or GET /api/repo/fixtures ($0.01 Base USDC) for paid x402 workflows, or connect Streamable HTTP MCP at /mcp.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { summary: "Service health & pricing metadata", responses: { 200: { description: "Healthy JSON payload" } } },
      },
      "/api/sample/audit": {
        get: {
          summary: "Free calibrated package-repo supply-chain sample audit",
          parameters: [{ name: "scenario", in: "query", schema: { type: "string" } }],
          responses: { 200: { description: "Sample audit output" } },
        },
      },
      "/api/repo/audit": {
        post: {
          summary: "10-rule Dockerfile/APT/pip/npm trust-bypass audit",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.auditUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    text: { type: "string" },
                    sourcePath: { type: "string" },
                  },
                },
                example: { text: SAMPLE_APT_PANIC_CONFIG, sourcePath: "Dockerfile" },
              },
            },
          },
          responses: {
            200: { description: "Audit findings", content: { "application/json": { example: sample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/repo/probe": {
        post: {
          summary: "SSRF-safe live mirror TLS expiry & APT InRelease Valid-Until probe",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.probeUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    url: { type: "string", format: "uri" },
                    checkInRelease: { type: "boolean" },
                  },
                  required: ["url"],
                },
                example: { url: "https://archive.ubuntu.com/ubuntu/dists/noble/InRelease", checkInRelease: true },
              },
            },
          },
          responses: {
            200: { description: "Live mirror TLS & freshness result" },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/repo/harden": {
        post: {
          summary: "Generate scoped DEB822 Signed-By sources, strict apt.conf & CI preflight",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.hardenUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    distro: { type: "string" },
                    ecosystem: { type: "string" },
                    vendorRepoUrl: { type: "string" },
                  },
                },
                example: { distro: "noble", ecosystem: "ubuntu" },
              },
            },
          },
          responses: {
            200: { description: "Hardened DEB822 & apt.conf bundle", content: { "application/json": { example: hardenSample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/repo/fixtures": {
        get: {
          summary: "Fetch calibrated APT panic-bypass & DEB822 fixtures",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.fixturesUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            200: { description: "Calibrated fixture pack" },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Zero-dependency APT/Docker/pip/npm package-repo trust-bypass auditor, live TLS & InRelease Valid-Until probe, and DEB822 Signed-By generator.

- Home & Interactive Auditor: ${baseUrl}/
- Remote MCP (Streamable HTTP): ${baseUrl}/mcp
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- Shareable Report: ${baseUrl}/report?scenario=apt_cert_panic_bypass
- Paid x402 Endpoints (Base USDC -> ${PAY_TO_ADDRESS}):
  - POST ${baseUrl}/api/repo/audit ($0.01)
  - POST ${baseUrl}/api/repo/probe ($0.01)
  - POST ${baseUrl}/api/repo/harden ($0.01)
  - GET ${baseUrl}/api/repo/fixtures ($0.01)
- $19 MIT Supply-Chain Kit: ${baseUrl}/#kit-checkout
- Sovereign AI All-126-Kit Bundle ($59): ${HUB_URL}/
- Guides:
${REPOGUARD_GUIDES.map((g) => `  - ${baseUrl}/guides/${g.slug} — ${g.title}`).join("\n")}
`;
}
