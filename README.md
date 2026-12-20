# WebShield Pro v3.2 (Global Edition) — Symbolic Taint SAST, White-Knight Anti-AI-Hacker WAF & 5-Regime Privacy Suite

[![Tests](https://img.shields.io/badge/tests-16%2F16%20passing-15803D)]()
[![OWASP #1](https://img.shields.io/badge/OWASP%20BenchmarkPython-%231%20(J%3D%2B0.910%20%7C%20F1%3D95.0%25)-1E40AF)](./BENCHMARK_LEADERBOARD.md)
[![Mozilla Grade](https://img.shields.io/badge/Mozilla%20Observatory-130%2F100%20(Grade%20A%2B)-15803D)](./BENCHMARK_LEADERBOARD.md)
[![Compliance](https://img.shields.io/badge/Compliance-GDPR%20%7C%20CCPA%20%7C%20NIS2%20%7C%20PDPA%20%7C%20HK--PDPO-1E40AF)]()
[![Instant Download](https://img.shields.io/badge/Stripe-Instant%20Download%20%2459-635BFF)](https://buy.stripe.com/eVqaEZ1rAd3F0Ip6iPe3e04)
[![MCP Ready](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20Stdio%20Server-0F172A)](./webshield_pro/webshield_mcp_server.py)
[![dekantechnologies/webshield-pro MCP server](https://glama.ai/mcp/servers/dekantechnologies/webshield-pro/badges/score.svg)](https://glama.ai/mcp/servers/dekantechnologies/webshield-pro)

**100% authorized passive & offline pre-deploy security suite protecting Python (Flask/FastAPI/Django) and TypeScript/JavaScript (Next.js App Router/Express/Prisma) web applications against autonomous AI exploit frameworks (`PentAGI`, `Nuclei`, LLM Denial-of-Wallet bots) — achieving `#1` rank on official `OWASP BenchmarkPython (n = 1,230)` and auto-generating 7 drop-in remediation files.**

![Unified Algorithmic Architecture](./docs/assets/architecture_paperdraw.png)

## Why WebShield Pro v3.2 Outperforms `PyCQA Bandit` & `Bearer SAST`

Legacy context-free AST scanners (`Bandit`, `32.8%` FPR, `J = -0.0291`) flag every dynamic SQL/shell sink blindly, while path-insensitive taint scanners (`Bearer v1.51.1`, `73.4%` FPR, `J = +0.0448`) merge unreachable dead branches and container overwrites. `WebShield Pro v3.2` evaluates a **4-Tuple Symbolic Abstract Lattice `D = <t, c, S, M>`** across both Python (`python_ast_taint.py`) and TypeScript/Next.js routes (`js_ts_route_taint.py`):
- **`t` (Provenance-Tracked Taint) & `c` (Constant Folding + Dead-Branch Pruning)**: Evaluates branch guards (`10*3 > 20`, switch dispatch, arithmetic bounds) to prune unreachable tainted branches before sink evaluation.
- **`S` (Sanitizer & Early-Return Guard Refinement)**: Recognizes parameterized SQL placeholders, `html.escape`, `shlex.quote`, `Number()` / Zod parsing, and early-return `.hostname` / `'../'` validation guards across variable aliases.
- **`M` (Container Element Lattice)**: Tracks per-index/per-key taint across `list.append/pop`, `dict[k]`, `ConfigParser`, and JS object destructuring in **`3.86 ms/file`** (`10x` faster than Bearer).
- **Hard Legal White-Knight Guardrail**: Enforces `owner_authorized=True` (`PermissionError` otherwise) for full compliance with US CFAA, UK CMA, EU GDPR/NIS2, SG PDPA, and HK Cap. 106 s.27A / PDPO 2026.

![Empirical Benchmark & Algorithmic Ablation Proof](./docs/assets/benchmark_ablation_nature.png)

| Official Public Benchmark | Test Cases (`n`) | `WebShield Pro v3.2` Rank & Score | External Competitors |
|---|---:|---|---|
| **`OWASP BenchmarkPython v0.1`** | `1,230` | **`#1` (`J = +0.9101`, `F1 = 94.98%`, `1.03%` FPR, `4.75s`)** | `Bearer v1.51.1` (`J = +0.0448`, `73.4%` FPR, `48s`) · `Bandit v1.9.4` (`J = -0.0291`, `32.8%` FPR) |
| **`Mozilla HTTP Observatory` Rubric** | `10 Categories` | **`130/100` (`Grade A+` post-hardening)** | Default web stack: `10/100` (`Grade F`) |

See full reproducible breakdown in [`BENCHMARK_LEADERBOARD.md`](./BENCHMARK_LEADERBOARD.md).

## 1-Command Zero-Clone Audit (`uvx`)

```bash
uvx --from git+https://github.com/dekantechnologies/webshield-pro webshield --local-project . --out-dir ./hardening-pack
```

- **Live Free Browser Grader**: https://dekantechnologies.github.io/webshield-pro/
- **Built-in Local MCP Server (Claude Code / Cursor / Cline)**: `python -m webshield_pro.webshield_mcp_server` ([`webshield_mcp_server.py`](./webshield_pro/webshield_mcp_server.py))
- **Official Public Benchmark Leaderboard**: [`BENCHMARK_LEADERBOARD.md`](./BENCHMARK_LEADERBOARD.md)

## Glama MCP Directory & Online Inspector
Browse tools, inspect the security quality score, and test `webshield-pro` online via [Glama MCP Servers (`dekantechnologies/webshield-pro`)](https://glama.ai/mcp/servers/dekantechnologies/webshield-pro) and [MCP Inspector](https://glama.ai/mcp/inspector).


### Open-Core MIT CLI vs Paid Commercial & Agency Suite (`$59` Company / `$249` Global Agency & MSP)

| Capability | Free Open-Core Repo (`MIT`) | Paid Commercial & Agency Suite (`.zip` Instant Delivery) |
|---|---|---|
| Single-project Python & TypeScript Symbolic Taint CLI + Local MCP Server | Included | Included |
| Baseline 7-file Cloudflare/Nginx/SARIF Output | Included | Included |
| **White-Label Multi-Client Batch Portfolio Auditor + Posture Drift Monitor (`agency_portfolio_summary.csv`)** | — | **Included (`pro_suite/agency_whitelabel_and_batch_auditor.py`)** |
| **Custom-Branded Bilingual (EN/繁中) Client Handover Certificates (`--agency-name`, `--brand-hex`)** | — | **Included (`pro_suite/`)** |
| **Production Drop-In Next.js LLM Rate-Limit Middleware (`130/100 A+`), Supabase RLS SQL Lockdown & Daily Drift CI** | — | **Included (`hardening_templates/` — 6 production templates)** |
| **Commercial / Unlimited Client White-Label License + Official Stripe Tax Invoice** | — | **Included (`$59` Company / `$249` Global Agency/MSP)** |

## Commercial Self-Serve Licenses (Instant Automated ZIP Redirect + Official Stripe Tax Invoice)
- **[Single Company Global Hardening Kit (v3.2) — $59 USD](https://buy.stripe.com/eVqaEZ1rAd3F0Ip6iPe3e04)**
- **[Global Web Agency, MSP & Outsourced Data-Processor Unlimited Client Domains Pack (v3.2) — $249 USD](https://buy.stripe.com/3cI00l6LU2p1bn3ePle3e05)**

---

## Dekan 2026 Enterprise AI Security & Compliance Suite (3-Layer Defense)

| Layer | Product & Live Demo | Official Public Benchmark `#1` Proof | Self-Serve Commercial License |
|---|---|---|---|
| **1. Agent Runtime & FinOps** | **[AgentGuard Pro v4.2](https://github.com/dekantechnologies/agentguard-pro)** · [Live Calculator](https://dekantechnologies.github.io/agentguard-pro/) | **`#1` `MCPTox` (`J=+0.755`, `0%` FPR)** & **`#1` `InjecAgent` (`J=+0.718`, `0%` FPR)** | [Solo `$49`](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02) · [Team `$199`](https://buy.stripe.com/00w5kFeem7JlaiZdLhe3e03) |
| **2. Web App SAST & Anti-AI WAF** | **[WebShield Pro v3.2](https://github.com/dekantechnologies/webshield-pro)** · [Live Grader](https://dekantechnologies.github.io/webshield-pro/) | **`#1` `OWASP BenchmarkPython` (`J=+0.910`, `F1=95.0%`, `1.03%` FPR)** · **`130/100 A+`** | [Company `$59`](https://buy.stripe.com/eVqaEZ1rAd3F0Ip6iPe3e04) · [Agency `$249`](https://buy.stripe.com/3cI00l6LU2p1bn3ePle3e05) |
| **3. LLM PII Vault & EU AI Act BOM** | **[ComplyGuard Pro v1.0](https://github.com/dekantechnologies/complyguard-pro)** · [Live PII Studio](https://dekantechnologies.github.io/complyguard-pro/) | **`#1` `Global Checksum PII` (`J=+1.000`, `0%` FPR vs `93.3%` Regex FPR)** · `CycloneDX v1.6` | [Company `$69`](https://buy.stripe.com/bJe14p7PY9RtgHn0Yve3e06) · [Enterprise `$279`](https://buy.stripe.com/5kQ28t1rA9Rt3UB9v1e3e07) |
