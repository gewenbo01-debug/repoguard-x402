import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditRepoConfig,
  generateHardeningPlan,
  probeMirrorHealth,
} from "./repoEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_package_repo_config",
    description:
      "Audit Dockerfile, DEB822 ubuntu.sources, sources.list, apt.conf, pip.conf, .npmrc, or CI YAML against 10 supply-chain trust rules (RPO-01..RPO-10) for Verify-Peer=false, [trusted=yes], and plain HTTP mirrors.",
    annotations: {
      title: "Package-Repo Supply-Chain Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 262144, description: "Dockerfile, ubuntu.sources, apt.conf, or CI workflow content" },
        sourcePath: { type: "string", maxLength: 256, description: "Optional filename label (e.g. Dockerfile)" },
      },
    },
  },
  {
    name: "probe_package_mirror_tls",
    description:
      "Probe a public package repository URL with SSRF protection to inspect TLS leaf certificate expiry and APT InRelease Valid-Until timestamps.",
    annotations: {
      title: "Live Package Mirror TLS & InRelease Probe",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", maxLength: 512, description: "Public HTTPS package mirror URL (e.g. https://archive.ubuntu.com/ubuntu/dists/noble/InRelease)" },
        checkInRelease: { type: "boolean", description: "Whether to parse APT InRelease Date and Valid-Until headers" },
      },
      required: ["url"],
    },
  },
  {
    name: "generate_deb822_hardening",
    description:
      "Generate scoped DEB822 ubuntu.sources with explicit Signed-By keyring bindings, strict apt.conf, and a safe TLS preflight script.",
    annotations: {
      title: "DEB822 Signed-By Hardening Generator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        distro: { type: "string", maxLength: 32, description: "Ubuntu or Debian codename (e.g. noble, jammy, bookworm)" },
        ecosystem: { type: "string", maxLength: 16, description: "Target distribution family (ubuntu or debian)" },
        vendorRepoUrl: { type: "string", format: "uri", maxLength: 512, description: "Optional third-party vendor repository URI" },
      },
    },
  },
  {
    name: "get_repoguard_health",
    description: "Return RepoGuard x402 service metadata, Base USDC settlement address, and monitored mirrors.",
    annotations: {
      title: "RepoGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message, data) {
  return { jsonrpc: "2.0", id, error: data ? { code, message, data } : { code, message } };
}

export async function handleMcpRequest(rpc, req = null, deps = {}) {
  if (!rpc || typeof rpc !== "object") {
    return jsonRpcError(null, -32600, "Invalid JSON-RPC payload");
  }
  const { id = null, method, params = {} } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    const requestedVersion = params?.protocolVersion || "2026-07-28";
    return jsonRpcResult(id, {
      protocolVersion: requestedVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVICE_ID, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "get_repoguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_NAME,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                pricing: PRICING,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (toolName === "audit_package_repo_config") {
      const result = auditRepoConfig(args);
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] });
    }

    if (toolName === "generate_deb822_hardening") {
      const result = generateHardeningPlan(args);
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] });
    }

    if (toolName === "probe_package_mirror_tls") {
      if (req && extractPaymentHeader(req)) {
        const settle = await verifyAndSettleX402({
          req,
          amountAtomic: PRICING.probeAtomic,
          resourceUrl: `${CANONICAL_URL}/api/repo/probe`,
          description: "Live package mirror TLS & InRelease probe ($0.01 Base USDC)",
          fetchFn: deps.fetchFn,
        });
        if (!settle.paid) {
          return jsonRpcError(
            id,
            -32002,
            "Payment Required",
            buildPaymentRequiredBody({
              amountAtomic: PRICING.probeAtomic,
              resourceUrl: `${CANONICAL_URL}/api/repo/probe`,
              description: "Live package mirror TLS & InRelease probe ($0.01 Base USDC)",
            })
          );
        }
      }
      try {
        const result = await probeMirrorHealth(args, deps);
        return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] });
      } catch (err) {
        return jsonRpcError(id, -32602, err.message);
      }
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);
  }

  return jsonRpcError(id, -32601, `Unknown method: ${method}`);
}
