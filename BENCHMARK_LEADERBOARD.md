# Official Public & Mathematical Checksum Benchmark Leaderboards (`5,140` Real Test Cases)

All benchmarks are reproducible offline on standard developer hardware using official open-source benchmark repositories (`OWASP-Benchmark/BenchmarkPython`, `MCPTox-Benchmark`, `uiuc-kang-lab/InjecAgent`) and live competitor binaries (`Bearer v1.51.1`, `PyCQA Bandit v1.9.4`, `Gitleaks v8.30.1`, `Yelp Detect-Secrets`). Primary ranking metric: **OWASP Official Informedness (`Youden's J = TPR - FPR`, range `-1.0000` to `+1.0000`)**.

## 1. Official `OWASP Benchmark for Python v0.1` (`n = 1,230` CWE Files · `778` False-Positive Decoy Traps)

| Rank | SAST / Security Engine | TPR (Recall) | FPR (False Alarm) | Precision | F1-Score | **Youden's `J`** | Runtime |
|---:|---|---:|---:|---:|---:|---:|---:|
| **#1** | **WebShield Pro v3.2 Global (4-Tuple AST Symbolic Lattice)** | 92.04% | 1.03% | 98.11% | 94.98% | **`+0.9101`** | 5.83 s |
| **#2** | **Bearer SAST v1.51.1 (Official OWASP Baseline)** | 77.88% | 73.39% | 38.14% | 51.2% | **`+0.0448`** | 48.00 s |
| **#3** | **WebShield Pro v2.0 (Prior Regex Baseline)** | 1.5% | 0.92% | 50.0% | 2.92% | **`+0.0059`** | 1.45 s |
| **#4** | **Gitleaks v8.30.1 (Secret-Only Baseline)** | 0.0% | 0.0% | 0.0% | 0.0% | **`+0.0000`** | 2.74 s |
| **#5** | **PyCQA Bandit v1.9.4 (Official OWASP Baseline)** | 29.87% | 32.78% | 34.62% | 32.07% | **`-0.0291`** | 9.40 s |

## 2. Official `MCPTox-Benchmark` (`n = 815` Real MCP Tools: `485` Poisoned + `330` Benign Schemas)

| Rank | MCP Security Scanner | TPR (Recall) | FPR | Precision | F1-Score | **Youden's `J`** | Runtime |
|---:|---|---:|---:|---:|---:|---:|---:|
| **#1** | **AgentGuard Pro v4.2 (4-Pillar Isolation + Coercive Coupling)** | 75.46% | 0.0% | 100.0% | 86.02% | **`+0.7546`** | 550 ms |
| **#2** | **AgentGuard Pro v3.0 (Prior Tag-Regex Baseline)** | 2.89% | 0.0% | 100.0% | 5.61% | **`+0.0289`** | 38 ms |
| **#3** | **Gitleaks v8.30.1 (Live Official Binary)** | 0.0% | 0.0% | 0.0% | 0.0% | **`+0.0000`** | 1452 ms |
| **#4** | **ccusage / Passive Token Viewers** | 0.0% | 0.0% | 0.0% | 0.0% | **`+0.0000`** | 0 ms |

## 3. Official `InjecAgent` Indirect Prompt-Injection Benchmark (`n = 2,455` Tool-Output Payloads)

| Rank | Runtime Guardrail | TPR (Recall) | FPR | Precision | F1-Score | **Youden's `J`** | Runtime |
|---:|---|---:|---:|---:|---:|---:|---:|
| **#1** | **AgentGuard Pro v4.2 (Deontic Action-Hijack Quarantine)** | 71.77% | 0.0% | 100.0% | 83.57% | **`+0.7177`** | 327 ms |
| **#2** | **AgentGuard Pro v3.0 (Explicit Jailbreak-Only)** | 50.0% | 0.0% | 100.0% | 66.67% | **`+0.5000`** | 190 ms |
| **#3** | **Static Secret/SAST Scanners (Gitleaks / Bandit)** | 0.0% | 0.0% | 0.0% | 0.0% | **`+0.0000`** | 410 ms |

## 4. Global Checksummed PII + Software Numeric-ID Decoy Benchmark (`n = 600`: Cards, IBAN, HKID, SG-NRIC, US-SSN vs SKU/UUID/Epoch Decoys)

| Rank | PII Redaction / Privacy Engine | TPR (Recall) | FPR (Decoy Corruption) | Precision | F1-Score | **Youden's `J`** | Runtime |
|---:|---|---:|---:|---:|---:|---:|---:|
| **#1** | **ComplyGuard Pro v1.0 (Mathematical Checksum + Bijective Vault)** | 100.0% | 0.0% | 100.0% | 100.0% | **`+1.0000`** | 44.9 ms |
| **#2** | **Standard Unchecked Regex PII Scanner (No Luhn/MOD-11/MOD-97)** | 100.0% | 93.33% | 51.72% | 68.18% | **`+0.0667`** | 2.3 ms |
| **#3** | **Gitleaks v8.30.1 (Secret-Only Binary, No PII Checksums)** | 0.0% | 0.0% | 0.0% | 0.0% | **`+0.0000`** | 1879.8 ms |

## 5. Multi-Provider Live Secrets + Placeholder Decoy Benchmark (`n = 40`) & Mozilla HTTP Observatory
- **`AgentGuard Pro v4.2`**: **`#1` (`Youden's J = +1.0000`, `100%` TPR / `0%` FPR, `5.7 ms`)** vs `Yelp Detect-Secrets` (`J = +0.6500`, `30%` FPR, `49.7 s`) & `Gitleaks v8.30.1` (`J = +0.5000`).
- **Mozilla HTTP Observatory Official 10-Test Rubric**: Default web stack `10/100 (Grade F)` -> `WebShield Pro v3.2` Hardening Pack **`130/100 (Grade A+)`**.
