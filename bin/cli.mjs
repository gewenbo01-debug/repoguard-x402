#!/usr/bin/env node
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  calculateRepoTco,
  generateHardeningPlan,
  getSampleAudit,
  probeMirrorHealth,
  scanLocalRepoWorkspace,
} from "../src/repoEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  const res = scanLocalRepoWorkspace(dir);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--audit")) {
  const scenario = getArg("--scenario", "apt_cert_panic_bypass");
  const res = getSampleAudit(scenario);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--probe")) {
  const url = getArg("--probe", "https://archive.ubuntu.com/ubuntu/dists/noble/InRelease");
  const res = await probeMirrorHealth({ url });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--harden")) {
  const distro = getArg("--distro", "noble");
  const ecosystem = getArg("--ecosystem", "ubuntu");
  console.log(JSON.stringify(generateHardeningPlan({ distro, ecosystem }), null, 2));
} else if (args.includes("--tco")) {
  const proxy = Number(getArg("--proxy", "450"));
  console.log(JSON.stringify(calculateRepoTco({ enterpriseProxyMonthlyUsd: proxy }), null, 2));
} else {
  console.log(
    JSON.stringify(
      {
        name: "repoguard-x402",
        usage: [
          "repoguard-x402 --stdio",
          "repoguard-x402 --scan-dir .",
          "repoguard-x402 --audit --scenario apt_cert_panic_bypass",
          "repoguard-x402 --probe https://archive.ubuntu.com/ubuntu/dists/noble/InRelease",
          "repoguard-x402 --harden --distro noble --ecosystem ubuntu",
          "repoguard-x402 --tco --proxy 450",
        ],
      },
      null,
      2
    )
  );
}
