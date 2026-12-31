# RepoGuard x402 · Package-Repo TLS Expiry, APT Trust-Bypass & DEB822 Supply-Chain Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-repoguard-x402-5e7694f0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-repoguard-x402-5e7694f0)

Zero-dependency 10-rule auditor (`RPO-01..RPO-10`) for `Dockerfile`, DEB822 `ubuntu.sources`, `sources.list`, `apt.conf`, `pip.conf`, `.npmrc`, and GitHub Actions workflows, paired with an SSRF-safe live TLS + APT `InRelease` `Valid-Until` mirror probe and pinned DEB822 `Signed-By` generator over REST, x402 Base USDC (`$0.01`), Streamable HTTP MCP, and local `stdio` CLI.

## Links

- **Live:** [repoguard.psyverse.fun](https://repoguard.psyverse.fun)
- **Remote MCP:** `https://repoguard.psyverse.fun/mcp`
- **Glama MCP Connector:** [glama.ai/mcp/connectors/io.github.gewenbo01-debug/repoguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/repoguard-x402)
- **GitHub:** [github.com/gewenbo01-debug/repoguard-x402](https://github.com/gewenbo01-debug/repoguard-x402)
- **Sovereign AI Hub:** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Paid x402 Endpoints (Base USDC `eip155:8453`)

| Endpoint | Price | Output |
| :--- | :--- | :--- |
| `POST /api/repo/audit` | `$0.01` | 10-rule APT/Docker/pip/npm trust-bypass audit (`RPO-01..RPO-10`) & risk score |
| `POST /api/repo/probe` | `$0.01` | SSRF-safe live TLS cert expiry + APT `InRelease` `Valid-Until` mirror probe |
| `POST /api/repo/harden` | `$0.01` | Pinned DEB822 `ubuntu.sources` (`Signed-By`), strict `apt.conf`, & CI preflight fix |
| `GET /api/repo/fixtures` | `$0.01` | Calibrated `apt [trusted=yes]`, `Verify-Peer false` & hardened DEB822 test fixtures |

## Local CLI & stdio MCP

```bash
npx -y github:gewenbo01-debug/repoguard-x402 --audit --scenario apt_cert_panic_bypass
npx -y github:gewenbo01-debug/repoguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/repoguard-x402 --probe https://packages.ubuntu.com
npx -y github:gewenbo01-debug/repoguard-x402 --harden --distro noble
npx -y github:gewenbo01-debug/repoguard-x402 --stdio
```

## RepoGuard Supply-Chain Kit ($19)

Eight zero-dependency MIT files (`repoguard-engine.mjs`, `repoguard-preflight.sh`, `ubuntu-hardened.sources`, `99-repoguard-strict-tls.conf`, `pip-npm-strict-guard.sh`, `ci-repo-gate.mjs`, `x402-paywall.mjs`, `README.md`) — verifiable across 5 EVM chains (USDC/USDT) or included in the **$59 Sovereign AI All-126-Kit Bundle**.
