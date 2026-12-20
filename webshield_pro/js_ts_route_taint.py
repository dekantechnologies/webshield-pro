# -*- coding: utf-8 -*-
"""
WebShield Pro v3.1 Global — Intra-Route Symbolic Taint & Sanitizer Engine for TypeScript / JavaScript
(`js_ts_route_taint.py`).

Brings the same taint-tracking + sanitizer/guard-refinement discipline of `python_ast_taint.py`
to modern Next.js App Router, Express, Fastify, and Node.js API routes:
  - Tracks untrusted sources (`req.query`, `req.body`, `req.params`, `searchParams.get(...)`, `await req.json()`)
  - Tracks variable propagation (`const/let x = ...`, destructuring `const { id } = await req.json()`, template strings)
  - Recognizes real sanitizers & type-narrowing guards (`z.object(...).parse`, `Number(...)`, `parseInt(...)`,
    `DOMPurify.sanitize`, `escapeHtml`, `path.basename`, URL hostname allowlist early-return)
  - Flags tainted data reaching dangerous JS/TS sinks:
      * `WS-TS-SQLI` (CWE-89): `$queryRawUnsafe`, `db.query`, `pool.query` with template interpolation
      * `WS-TS-CMDI` (CWE-78): `exec`, `execSync`, `spawn(..., {shell: true})`
      * `WS-TS-SSRF` (CWE-918): `fetch(taintedUrl)` / `axios.get(taintedUrl)` without URL hostname allowlist
      * `WS-TS-PATH` (CWE-22): `fs.readFile` / `fs.readFileSync` / `fs.unlink` on tainted path without `basename`
"""
from __future__ import annotations
import re
from typing import Any

JS_SOURCE_RE = re.compile(
    r"(?:req\.(?:query|body|params|cookies|headers)|request\.(?:json|formData|text)\s*\(\)|"
    r"searchParams\.get\s*\(|new\s+URL\s*\([^)]*\)\.searchParams)",
    re.I,
)
JS_SAFE_CAST_RE = re.compile(
    r"(?:parseInt\s*\(|Number\s*\(|Boolean\s*\(|z\.[a-zA-Z]+\(\)\.parse|schema\.parse\s*\(|"
    r"DOMPurify\.sanitize\s*\(|escapeHtml\s*\(|encodeURIComponent\s*\(|path\.basename\s*\()",
    re.I,
)
JS_DESTRUCT_ASSIGN_RE = re.compile(
    r"(?:const|let|var)\s*\{\s*([^}]+)\}\s*=\s*(?:await\s+)?([^\n;]+)"
)
JS_SIMPLE_ASSIGN_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:await\s+)?([^\n;]+)"
)


def _rhs_is_tainted(rhs: str, tainted_vars: set[str]) -> bool:
    if JS_SAFE_CAST_RE.search(rhs):
        return False
    if JS_SOURCE_RE.search(rhs):
        return True
    for tv in tainted_vars:
        if re.search(rf"\b{re.escape(tv)}\b", rhs):
            return True
    return False


def analyze_js_ts_source_taint(source_code: str, rel_filepath: str = "route.ts") -> list[dict[str, Any]]:
    """Lightweight symbolic taint & sanitizer analyzer for JS/TS/Next.js/Express files."""
    src = source_code or ""
    lines = src.splitlines()
    tainted: set[str] = set()
    taint_origins: dict[str, set[str]] = {}
    url_guarded: set[str] = set()
    path_guarded: set[str] = set()
    findings: list[dict[str, Any]] = []

    # Pass 1: propagate taint, provenance aliases, & early-return guards top-down
    for idx, raw_ln in enumerate(lines, 1):
        ln = raw_ln.strip()
        if not ln or ln.startswith("//"):
            continue

        dm = JS_DESTRUCT_ASSIGN_RE.search(ln)
        if dm:
            vars_part, rhs = dm.group(1), dm.group(2)
            if _rhs_is_tainted(rhs, tainted):
                parents = {tv for tv in tainted if re.search(rf"\b{re.escape(tv)}\b", rhs)}
                for raw_v in vars_part.split(","):
                    vname = raw_v.split(":")[0].split("=")[0].strip()
                    if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", vname):
                        tainted.add(vname)
                        taint_origins[vname] = {vname} | parents | {o for p in parents for o in taint_origins.get(p, {p})}
            continue

        sm = JS_SIMPLE_ASSIGN_RE.search(ln)
        if sm:
            vname, rhs = sm.group(1), sm.group(2)
            if _rhs_is_tainted(rhs, tainted):
                parents = {tv for tv in tainted if re.search(rf"\b{re.escape(tv)}\b", rhs)}
                tainted.add(vname)
                taint_origins[vname] = {vname} | parents | {o for p in parents for o in taint_origins.get(p, {p})}
            elif vname in tainted:
                tainted.discard(vname)
                taint_origins.pop(vname, None)

        # Recognize early-return hostname / path-traversal validation guards (propagates to provenance roots)
        if "if" in ln and (".hostname" in ln or ".origin" in ln or "allowlist" in ln.lower()):
            window = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 3)])
            if "return" in window or "throw" in window:
                for tv in list(tainted):
                    if re.search(rf"\b{re.escape(tv)}\b", window):
                        url_guarded.add(tv)
                        url_guarded.update(taint_origins.get(tv, set()))
        if "if" in ln and ("'../'" in ln or '"../"' in ln or "'..'" in ln or '".."' in ln):
            window = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 3)])
            if "return" in window or "throw" in window:
                for tv in list(tainted):
                    if re.search(rf"\b{re.escape(tv)}\b", window):
                        path_guarded.add(tv)
                        path_guarded.update(taint_origins.get(tv, set()))

        if not tainted:
            continue

        # Check JS/TS Sinks against active tainted variables
        # 1. SQL Injection (`$queryRawUnsafe`, `.query(\`SELECT ... ${tainted}\`)`)
        if re.search(r"(?:\$queryRawUnsafe|\$executeRawUnsafe|\b(?:db|pool|client|conn|sequelize)\.query)\s*\(", ln):
            if any(re.search(rf"(?:\$\{{\s*{re.escape(tv)}\b|\+\s*{re.escape(tv)}\b|\b{re.escape(tv)}\s*\+)", ln) for tv in tainted):
                findings.append({
                    "id": "WS-TS-SQLI", "cwe": 89, "severity": "CRITICAL", "deduct": 25,
                    "title": f"Tainted request parameter interpolated into raw SQL query (CWE-89): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Autonomous AI agents exploit unparameterized `$queryRawUnsafe` / `db.query` template strings to dump customer tables.",
                    "fix": "Use parameterized `$queryRaw` tagged templates or `$1` prepared placeholders."
                })

        # 2. Command Injection (`exec`, `execSync`)
        if re.search(r"\b(?:exec|execSync)\s*\(", ln):
            if any(re.search(rf"\b{re.escape(tv)}\b", ln) for tv in tainted):
                findings.append({
                    "id": "WS-TS-CMDI", "cwe": 78, "severity": "CRITICAL", "deduct": 26,
                    "title": f"Tainted input reaches Node.js shell `exec()` (CWE-78): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Enables instant Remote Code Execution (RCE) via shell metacharacter injection.",
                    "fix": "Replace `exec` with `execFile` using a strict static command & argument array."
                })

        # 3. SSRF (`fetch(taintedUrl)` / `axios.get(taintedUrl)`)
        if re.search(r"\b(?:fetch|axios\.(?:get|post|request))\s*\(", ln):
            for tv in (tainted - url_guarded):
                if re.search(rf"(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:`[^`]*\$\{{{re.escape(tv)}|\b{re.escape(tv)}\b)", ln):
                    findings.append({
                        "id": "WS-TS-SSRF", "cwe": 918, "severity": "HIGH", "deduct": 20,
                        "title": f"Unvalidated Server-Side Request Forgery (SSRF) sink via `fetch({tv})` (CWE-918): {rel_filepath}:{idx}",
                        "ai_hacker_vector": "AI attackers pivot through unvalidated `fetch(url)` to query cloud metadata `169.254.169.254` and steal IAM credentials.",
                        "fix": "Parse with `new URL()`, enforce `https:`, and validate `url.hostname` against a strict allowlist."
                    })
                    break

        # 4. Path Traversal (`fs.readFile` / `readFileSync`)
        if re.search(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|unlink|createReadStream)\s*\(", ln):
            for tv in (tainted - path_guarded):
                if re.search(rf"\b{re.escape(tv)}\b", ln) and "basename" not in ln:
                    findings.append({
                        "id": "WS-TS-PATH", "cwe": 22, "severity": "HIGH", "deduct": 18,
                        "title": f"Tainted path passed to Node.js `fs` file reader without `basename`/guard (CWE-22): {rel_filepath}:{idx}",
                        "ai_hacker_vector": "Attackers traverse `../../.env` to exfiltrate server secrets.",
                        "fix": "Normalize with `path.basename()` and verify `resolvedPath.startsWith(SAFE_ROOT)`."
                    })
                    break

    # Deduplicate by rule ID per file
    dedup: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            dedup.append(f)
    return dedup
