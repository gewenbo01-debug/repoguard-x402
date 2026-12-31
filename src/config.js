export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/repoguard-x402";
export const SERVICE_NAME = "RepoGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://repoguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/repoguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/repoguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/repoguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payapi.network";

export const REPOGUARD_SIGNING_SECRET =
  process.env.REPOGUARD_SIGNING_SECRET || "repoguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditUsd: 0.01,
  auditAtomic: "10000",
  probeUsd: 0.01,
  probeAtomic: "10000",
  hardenUsd: 0.01,
  hardenAtomic: "10000",
  fixturesUsd: 0.01,
  fixturesAtomic: "10000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const MONITORED_MIRRORS = [
  { id: "ubuntu-archive", label: "Ubuntu Archive (archive.ubuntu.com)", url: "https://archive.ubuntu.com/ubuntu/dists/noble/InRelease" },
  { id: "ubuntu-packages", label: "Ubuntu Packages Portal (packages.ubuntu.com)", url: "https://packages.ubuntu.com/" },
  { id: "ubuntu-security", label: "Ubuntu Security Mirror (security.ubuntu.com)", url: "https://security.ubuntu.com/ubuntu/dists/noble-security/InRelease" },
  { id: "debian-deb", label: "Debian Main Mirror (deb.debian.org)", url: "https://deb.debian.org/debian/dists/bookworm/InRelease" },
  { id: "pypi-org", label: "Python Package Index (pypi.org)", url: "https://pypi.org/simple/" },
  { id: "npm-registry", label: "npm Registry (registry.npmjs.org)", url: "https://registry.npmjs.org/" },
];

export const SAMPLE_SCENARIOS = [
  { id: "apt_cert_panic_bypass", label: "APT Cert Outage Panic Bypass (Verify-Peer=false + trusted=yes)" },
  { id: "docker_multi_eco_insecure", label: "Docker Multi-Ecosystem Insecure (apk --allow-untrusted + pip/npm)" },
  { id: "hardened_deb822_signed_by", label: "Hardened DEB822 ubuntu.sources (Signed-By + HTTPS)" },
];

export const REPOGUARD_GUIDES = [
  {
    slug: "ubuntu-packages-cert-expiry-without-verify-peer-false",
    title: "Ubuntu Package Cert Expiry Fix Without Verify-Peer=false or [trusted=yes]",
    description:
      "How to survive packages.ubuntu.com TLS cert outages and InRelease expiry in Docker and CI without disabling APT peer or GPG checks.",
    competitor: "JFrog Artifactory Pro ($350-$1,200/mo)",
    summary:
      "When packages.ubuntu.com or an upstream PPA certificate expires, copying Verify-Peer=false or [trusted=yes] into Dockerfiles fixes the build for 5 minutes and leaves production vulnerable to MITM package injection for years.",
    pitfalls: [
      "Setting Acquire::https::Verify-Peer \"false\" silently accepts rogue certificates on every subsequent apt-get install.",
      "Adding [trusted=yes] in sources.list or DEB822 disables GPG signature verification across the entire archive.",
      "Running apt-get update over plain http:// allows upstream proxies or compromised Wi-Fi to serve tampered .deb payloads.",
      "Splitting RUN apt-get update from RUN apt-get install caches stale package indices inside Docker layers.",
    ],
    rows: [
      ["Setup & Hosting", "Zero-dependency CLI & DEB822 files ($19 once)", "Self-hosted or SaaS binary proxy ($350+/mo)"],
      ["Cert Expiry Pre-Flight", "Checks TLS validTo + InRelease Valid-Until in <200ms", "Caches packages locally behind internal TLS"],
      ["CI Panic Bypass Gate", "Blocks Verify-Peer=false & [trusted=yes] in PRs", "Requires enterprise Xray add-on"],
      ["Audit Speed", "<5ms local CLI / MCP scan before docker build", "Full artifact indexing pipeline"],
    ],
    competitorRule:
      "Choose JFrog Artifactory Pro if your regulated enterprise requires an air-gapped internal binary cache and SLA-backed artifact retention across 500+ developers; choose RepoGuard x402 if you need immediate CI cert-expiry preflight and zero-cost DEB822 Signed-By hardening.",
    faqs: [
      {
        q: "Why did packages.ubuntu.com certificate expiration break CI builds?",
        a: "Automated jobs that curl packages.ubuntu.com or point APT at unmirrored HTTPS endpoints fail strict TLS handshake validation the moment the leaf certificate passes its NotAfter timestamp.",
      },
      {
        q: "Does [trusted=yes] only bypass TLS or also GPG signatures?",
        a: "It bypasses APT cryptographic Release signature validation entirely, meaning unsigned or tampered Packages indices are accepted without warning.",
      },
      {
        q: "What is the safest zero-cost fallback when an Ubuntu mirror cert expires?",
        a: "Verify ca-certificates is current, switch to a signed HTTPS mirror in DEB822 ubuntu.sources with explicit Signed-By keyring pinning, and run a strict TLS pre-flight probe instead of disabling Verify-Peer.",
      },
      {
        q: "How does RepoGuard probe mirror certificates safely?",
        a: "It blocks private IPs and loopback hosts against SSRF, inspects the live TLS leaf certificate validTo and InRelease Valid-Until timestamp, and fails fast with exit code 2 before docker build runs.",
      },
      {
        q: "Is the $19 RepoGuard Supply-Chain Kit self-hosted?",
        a: "Yes, all 8 MIT-licensed files run offline in Node.js, bash, and GitHub Actions with zero external telemetry.",
      },
    ],
  },
  {
    slug: "deb822-ubuntu-sources-signed-by-vs-apt-key",
    title: "DEB822 ubuntu.sources Signed-By Keyrings vs Deprecated apt-key",
    description:
      "Migrate legacy /etc/apt/sources.list and apt-key add commands to scoped DEB822 ubuntu.sources files that isolate third-party GPG trust.",
    competitor: "Cloudsmith Enterprise ($299-$950/mo)",
    summary:
      "Legacy apt-key add drops every third-party GPG key into the global /etc/apt/trusted.gpg keyring, letting a compromised NodeSource or Docker PPA sign arbitrary kernel or libc packages.",
    pitfalls: [
      "apt-key add trusts a single vendor key globally across every repository in sources.list.",
      "Legacy one-line sources.list omits Signed-By, leaving PPAs free to impersonate base Ubuntu security updates.",
      "Downloading keys via curl -k without verifying fingerprints exposes /usr/share/keyrings to MitM poisoning.",
      "Mixing Trusted: yes inside /etc/apt/sources.list.d/*.sources overrides keyrings even when Signed-By is set.",
    ],
    rows: [
      ["Key Scope Isolation", "Generates per-repo Signed-By DEB822 stanzas", "Hosted private repo with scoped tokens"],
      ["Migration Rule Engine", "Detects apt-key & missing Signed-By in 10 rules", "Web UI repo management only"],
      ["Offline CI Enforcement", "Single MIT script for GitHub Actions & GitLab", "Monthly per-seat SaaS subscription"],
      ["Base USDC API", "$0.01 per /api/repo/harden call", "No x402 agent micropayment"],
    ],
    competitorRule:
      "Choose Cloudsmith Enterprise if your team distributes commercial private .deb, RPM, and Docker artifacts to external enterprise customers with RBAC; choose RepoGuard x402 to audit and migrate existing Dockerfiles and Ubuntu servers to hardened DEB822 keyrings.",
    faqs: [
      {
        q: "Why did Debian and Ubuntu deprecate apt-key?",
        a: "Keys added with apt-key are trusted unconditionally for every configured repository, violating least-privilege isolation.",
      },
      {
        q: "How does Signed-By fix third-party PPA supply-chain risk?",
        a: "Signed-By binds a specific GPG keyring file inside /usr/share/keyrings/ solely to that single URIs stanza in ubuntu.sources.",
      },
      {
        q: "Does Ubuntu 24.04 Noble and 26.04 use DEB822 by default?",
        a: "Yes, /etc/apt/sources.list.d/ubuntu.sources uses multiline RFC822 DEB822 stanzas instead of one-line sources.list.",
      },
      {
        q: "Can RepoGuard convert a broken apt-get snippet into DEB822?",
        a: "Yes, POST /api/repo/harden and the --harden CLI emit ready-to-drop ubuntu.sources and 99-repoguard-strict-tls.conf files.",
      },
      {
        q: "Can AI coding agents check Dockerfiles via MCP before opening a PR?",
        a: "Yes, connect https://repoguard.psyverse.fun/mcp or run npx -y github:gewenbo01-debug/repoguard-x402 --stdio.",
      },
    ],
  },
  {
    slug: "pip-trusted-host-npm-strict-ssl-ci-supply-chain",
    title: "Why pip --trusted-host and npm strict-ssl=false Break CI Trust",
    description:
      "Detect and eliminate temporary TLS bypass flags across pip.conf, .npmrc, apk, and dnf configurations before they reach main.",
    competitor: "Snyk Container & Supply Chain ($52-$1,100/mo)",
    summary:
      "During transient mirror outages or corporate proxy hiccups, engineers add --trusted-host pypi.org or strict-ssl=false locally and commit the workaround straight into CI pipelines.",
    pitfalls: [
      "npm config set strict-ssl false disables TLS certificate checks for every transitive dependency tarball.",
      "pip install --trusted-host pypi.org inside requirements.txt or Dockerfile silently downgrades package trust.",
      "Setting NODE_TLS_REJECT_UNAUTHORIZED=0 in CI env vars disables TLS across all test and build steps.",
      "Using apk add --allow-untrusted or dnf --nogpgcheck accepts unsigned system binaries inside containers.",
    ],
    rows: [
      ["Multi-Ecosystem Scope", "APT, DEB822, APK, DNF, pip, npm, curl/wget", "Full CVE database + license dashboard"],
      ["Latency", "<5ms deterministic AST/regex scan", "30-90s cloud container image scan"],
      ["Pricing Model", "Free browser/CLI, $0.01 x402, $19 MIT Kit", "Per-developer monthly seat license"],
      ["Fix Generation", "Outputs exact strict-TLS restoration patch", "Advisory dashboard with upgrade PRs"],
    ],
    competitorRule:
      "Choose Snyk Container if you need continuous CVE vulnerability databases, SBOM compliance reports, and runtime Kubernetes workload monitoring; choose RepoGuard x402 for <5ms pre-commit blocking of TLS and signature bypasses across APT, pip, npm, and Docker.",
    faqs: [
      {
        q: "Is pip --trusted-host safe on HTTPS URLs?",
        a: "No, --trusted-host instructs pip to ignore invalid or expired HTTPS certificates, exposing installs to interception.",
      },
      {
        q: "What is the secure fix for corporate proxy TLS errors in pip and npm?",
        a: "Pass your internal root CA bundle via PIP_CERT or NODE_EXTRA_CA_CERTS instead of setting strict-ssl=false or NODE_TLS_REJECT_UNAUTHORIZED=0.",
      },
      {
        q: "Does RepoGuard flag curl -k piped into sh?",
        a: "Yes, RPO-03 immediately marks curl -k or wget --no-check-certificate piped to a shell as CRITICAL BLOCK.",
      },
      {
        q: "Can I run RepoGuard offline inside air-gapped CI?",
        a: "Yes, --scan-dir and --audit work 100% offline with zero network calls.",
      },
      {
        q: "How do I share an audit result with my DevOps team?",
        a: "Link directly to /report?scenario=... or embed /badge.svg in your repository README.",
      },
    ],
  },
  {
    slug: "apt-inrelease-valid-until-expiry-mirror-failover",
    title: "APT InRelease Valid-Until Expiry & Safe HTTPS Mirror Failover",
    description:
      "Stop silent APT Release-file expiry failures and frozen mirror rollbacks with deterministic Valid-Until checks and signed HTTPS failover.",
    competitor: "Chainguard Images ($1,500+/mo)",
    summary:
      "Even when TLS succeeds, stale package mirrors serve expired InRelease files or replay old vulnerable package versions unless Valid-Until and mirror freshness are verified before deployment.",
    pitfalls: [
      "Passing Acquire::Check-Valid-Until \"false\" disables replay-attack protection against frozen vulnerable mirrors.",
      "Hardcoding a single primary mirror URL causes immediate CI outages whenever that host's cert or CDN stalls.",
      "Using plain http:// mirrors strips transport confidentiality and allows active header injection.",
      "Ignoring clock skew in ephemeral containers causes valid Release files to fail signature timestamps.",
    ],
    rows: [
      ["InRelease Valid-Until Probe", "Live HTTP HEAD/GET check for Valid-Until & Date", "Maintains minimal zero-CVE distroless images"],
      ["Primary Target", "Existing Ubuntu/Debian Docker & CI pipelines", "Full base-image migration to Wolfi"],
      ["Cost", "$19 one-time MIT kit ($0.01/call API)", "Enterprise annual contract ($18k+/yr)"],
      ["Integration Time", "Drop-in 40-line shell preflight in 2 minutes", "Weeks of base-image refactoring"],
    ],
    competitorRule:
      "Choose Chainguard Images if your compliance mandate requires distroless Wolfi-based containers with contractual zero-CVE SLAs; choose RepoGuard x402 to keep standard Ubuntu/Debian Dockerfiles resilient against mirror cert and InRelease expiry in 2 minutes.",
    faqs: [
      {
        q: "What causes APT error Release file is not valid yet or expired?",
        a: "Either the container clock drifted or the mirror stopped syncing its signed InRelease file past the Valid-Until header.",
      },
      {
        q: "Why should Acquire::Check-Valid-Until=false be avoided in production?",
        a: "Disabling Valid-Until permits rollback attacks where an attacker serves an older signed Release file containing known unpatched CVEs.",
      },
      {
        q: "How can CI handle a regional Ubuntu mirror outage safely?",
        a: "Pre-probe the primary mirror's TLS leaf cert and InRelease headers, and switch only to another GPG-signed HTTPS mirror.",
      },
      {
        q: "Does RepoGuard require root privileges to scan?",
        a: "No, config auditing and remote TLS probing run unprivileged as a normal user or CI step.",
      },
      {
        q: "What happens if a private IP is passed to /api/repo/probe?",
        a: "RepoGuard enforces strict SSRF protection and immediately rejects localhost, RFC1918, and cloud metadata addresses.",
      },
    ],
  },
  {
    slug: "docker-apt-supply-chain-gate-vs-trivy",
    title: "Pre-Build Dockerfile Repo-Trust Gate vs Post-Build Trivy Image Scans",
    description:
      "Catch APT [trusted=yes], http:// mirrors, and Verify-Peer=false before docker build runs, complementing post-build CVE scanners.",
    competitor: "Aqua Trivy Enterprise ($400+/mo)",
    summary:
      "Post-build scanners inspect packages already installed in the final image, missing the build-time flags inside Dockerfile RUN layers that let an attacker hijack apt-get or pip during the build itself.",
    pitfalls: [
      "Final-layer container scanners cannot see temporary apt.conf bypasses deleted in the same RUN layer.",
      "Using ADD https://... without checksum verification downloads unauthenticated archives during image build.",
      "Leaving ubuntu:latest unpinned causes non-reproducible builds across Ubuntu LTS cycles.",
      "Installing build dependencies without --no-install-recommends bloats attack surface and image size.",
    ],
    rows: [
      ["When It Runs", "Pre-build on Dockerfile, .sources & CI YAML", "Post-build image & OS package CVE scan"],
      ["Catches Deleted Layer Hacks", "Yes — parses raw Dockerfile & CI commands", "Limited — inspects resulting filesystem"],
      ["Setup Footprint", "Zero-dependency Node/CLI (<5ms)", "Go binary + multi-hundred-MB vuln DB"],
      ["Commercial Cost", "Free CLI / $19 MIT Kit / $0.01 x402", "Enterprise console subscription"],
    ],
    competitorRule:
      "Choose Aqua Trivy Enterprise if you need full vulnerability CVE matching across compiled binaries, SBOM export, and Kubernetes admission controllers; pair RepoGuard x402 pre-build to block trust-bypass flags inside Dockerfiles and CI scripts.",
    faqs: [
      {
        q: "Why don't post-build CVE scanners catch Verify-Peer=false?",
        a: "If an engineer runs apt-get -o Acquire::https::Verify-Peer=false install curl and cleans apt caches, the final image filesystem looks identical to a clean build.",
      },
      {
        q: "Does RepoGuard work on multi-line Dockerfile RUN commands?",
        a: "Yes, its parser normalizes backslash-continued RUN lines and flags inline bypass flags accurately.",
      },
      {
        q: "Can RepoGuard run as a GitHub Actions pre-commit check?",
        a: "Yes, the included ci-repo-gate.mjs exits with code 2 whenever CRITICAL or HIGH repo trust bypasses exist.",
      },
      {
        q: "Are comment lines inside Dockerfiles ignored?",
        a: "Yes, lines beginning with # are ignored so documentation comments never trigger false positives.",
      },
      {
        q: "How much does the full 126-kit Sovereign AI bundle cost?",
        a: "$59 once for all 126 self-hosted MIT kits, or $9 for the Top-5 Starter Pack at sovereign-ai.psyverse.fun.",
      },
    ],
  },
];
