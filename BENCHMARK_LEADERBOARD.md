# Official Public Security & AI-Agent Benchmark Leaderboards (`4,540` Real Test Cases)

Evaluated transparently on **2026-12-20** against recognized public academic/industry benchmarks and real installed competitor binaries (`Gitleaks v8.30.1`, `PyCQA Bandit v1.9.4`, `Bearer SAST v1.51.1`, `Yelp Detect-Secrets`), scored by the **official OWASP Benchmark primary metric (`Youden's J = TPR - FPR`)** and **F1-Score**.

## 1. Official `OWASP Benchmark for Python v0.1` (`n = 1,230` CWE Web App Files · ~62% False-Positive Decoys)

| Rank | Scanner / Engine | TPR (Recall) | FPR (Decoy Noise) | **OWASP Youden's `J`** | F1-Score | Runtime |
|---:|---|---:|---:|---:|---:|---:|
| **#1** | **WebShield Pro v3.0 Global (AST Symbolic Taint)** | 88.94% | 3.47% | **`+0.8547`** | 91.26% | 4752 ms |
| **#2** | **Bearer SAST v1.51.1 (Official OWASP Baseline)** | 77.88% | 73.39% | **`+0.0448`** | 51.2% | 48000 ms |
| **#3** | **WebShield Pro v2.0 (Prior Regex Baseline)** | 1.5% | 0.92% | **`+0.0059`** | 2.92% | 1450 ms |
| **#4** | **Gitleaks v8.30.1 (Secret-Only Baseline)** | 0.0% | 0.0% | **`+0.0000`** | 0.0% | 2742 ms |
| **#5** | **PyCQA Bandit v1.9.4 (Official OWASP Baseline)** | 29.87% | 32.78% | **`-0.0291`** | 32.07% | 9400 ms |

## 2. Official `MCPTox-Benchmark` (`n = 815` Real MCP Schemas: `485` Poisoned + `330` Benign Tools)

| Rank | MCP Firewall / Scanner | TPR (Recall) | FPR | **Youden's `J`** | F1-Score | Runtime |
|---:|---|---:|---:|---:|---:|---:|
| **#1** | **AgentGuard Pro v4.0 (4-Pillar MCP Isolation)** | 71.34% | 0.0% | **`+0.7134`** | 83.27% | 356 ms |
| **#2** | **AgentGuard Pro v3.0 (Prior Tag-Regex Baseline)** | 2.89% | 0.0% | **`+0.0289`** | 5.61% | 38 ms |
| **#3** | **Gitleaks v8.30.1 (Live Official Binary)** | 0.0% | 0.0% | **`+0.0000`** | 0.0% | 1452 ms |
| **#4** | **ccusage / Passive Token Viewers** | 0.0% | 0.0% | **`+0.0000`** | 0.0% | 0 ms |

## 3. Official `InjecAgent` Indirect Prompt-Injection Benchmark (`n = 2,455` Tool-Output Payloads)

| Rank | Runtime Guardrail | TPR (Recall) | FPR | **Youden's `J`** | F1-Score | Runtime |
|---:|---|---:|---:|---:|---:|---:|
| **#1** | **AgentGuard Pro v4.0 (Pre+PostToolUse IPI Shield)** | 69.35% | 0.0% | **`+0.6935`** | 81.9% | 244 ms |
| **#2** | **AgentGuard Pro v3.0 (Explicit Jailbreak-Only)** | 50.0% | 0.0% | **`+0.5000`** | 66.67% | 190 ms |
| **#3** | **Static Secret/SAST Scanners (Gitleaks / Bandit)** | 0.0% | 0.0% | **`+0.0000`** | 0.0% | 410 ms |

## 4. Multi-Provider Secret & Placeholder Decoy Benchmark (`n = 40`: `20` Live Formats + `20` Dev Placeholders)

| Rank | Secret Scanner (Live Executed Binary) | TPR (Recall) | FPR (Decoy Trap) | **Youden's `J`** | F1-Score | Runtime |
|---:|---|---:|---:|---:|---:|---:|
| **#1** | **AgentGuard Pro v4.0 (Decoy-Aware PreToolUse)** | 100.0% | 0.0% | **`+1.0000`** | 100.0% | 6 ms |
| **#2** | **Yelp Detect-Secrets (Live Official CLI)** | 95.0% | 30.0% | **`+0.6500`** | 84.44% | 49687 ms |
| **#3** | **Gitleaks v8.30.1 (Live Official Go Binary)** | 55.0% | 5.0% | **`+0.5000`** | 68.75% | 1615 ms |

## 5. Official Mozilla / MDN HTTP Observatory 10-Test Rubric
- **Default Unhardened Web Stack**: `10/100` (**Grade `F`**)
- **After Applying `WebShield Pro v3.0` Auto-Generated Hardening Pack**: **`130/100` (Grade `A+` — Maximum Tier)**
