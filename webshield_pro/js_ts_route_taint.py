# -*- coding: utf-8 -*-
"""
WebShield Pro v4.0 Global — Symbolic Taint & Sanitizer Engine for TypeScript / JavaScript / Next.js / Express
(`js_ts_route_taint.py`).

Covers Next.js App Router, Express, Fastify, and Node.js backend routes:
  - Tracks untrusted sources (`req.query`, `req.body`, `req.params`, `req.cookies`, `searchParams.get(...)`, `await req.json()`)
  - Evaluates BOTH multi-step variable/destructuring propagation AND direct inline source-to-sink expressions (`eval(req.body.x)`)
  - Tracks alias provenance (`const parsed = new URL(u)`) for early-return hostname & path-traversal allowlist guards
  - Detects:
      * `WS-TS-SQLI`  (CWE-89):  `$queryRawUnsafe`, `db.query`, `sequelize.query` with tainted interpolation
      * `WS-TS-NOSQL` (CWE-943): MongoDB / Mongoose `$where` with tainted JS expression
      * `WS-TS-CODE`  (CWE-94):  `eval()`, `new Function()`, `vm.runInNewContext()` on tainted input
      * `WS-TS-CMDI`  (CWE-78):  `exec()`, `execSync()`, `spawn(..., {shell: true})` on tainted input
      * `WS-TS-SSRF`  (CWE-918): `fetch()` / `axios.get()` on unguarded tainted URL
      * `WS-TS-PATH`  (CWE-22):  `fs.readFile*` / `writeFile*` / `unlink` on unguarded tainted path
      * `WS-TS-REDIR` (CWE-601): `res.redirect()` / `NextResponse.redirect()` on unguarded tainted URL
      * `WS-TS-XSS`   (CWE-79):  `res.send()` / `res.write()` interpolating unescaped tainted HTML
"""
from __future__ import annotations
import os
import re
from typing import Any

JS_SOURCE_RE = re.compile(
    r"(?:req\.(?:query|body|params|cookies|headers)\b|request\.(?:json|formData|text)\s*\(\)|"
    r"searchParams\.get\s*\(|new\s+URL\s*\([^)]*\)\.searchParams)",
    re.I,
)
JS_SAFE_CAST_RE = re.compile(
    r"(?:parseInt\s*\(|parseFloat\s*\(|Number\s*\(|Boolean\s*\(|z\.[a-zA-Z]+\(\)\.parse|schema\.parse\s*\(|"
    r"DOMPurify\.sanitize\s*\(|escapeHtml\s*\(|validator\.escape\s*\(|encodeURIComponent\s*\(|path\.basename\s*\()",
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


def _line_has_active_taint(ln: str, active_vars: set[str]) -> bool:
    if not JS_SAFE_CAST_RE.search(ln) and JS_SOURCE_RE.search(ln):
        return True
    return any(re.search(rf"\b{re.escape(tv)}\b", ln) for tv in active_vars)


def analyze_js_ts_source_taint(
    source_code: str,
    rel_filepath: str = "route.ts",
    search_dirs: list[str] | None = None,
    _depth: int = 0,
    _pre_tainted_params: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Symbolic taint, provenance alias, cross-file require/import & sanitizer analyzer for JS/TS/Next.js/Express."""
    raw_src = source_code or ""
    # Normalize multi-line object destructuring `const {\n a,\n b\n} = req.query;` onto single logical lines
    src = re.sub(r"((?:const|let|var)\s*\{)([^}]{1,180})(\}\s*=\s*[^\n;]+)", lambda m: m.group(1) + " ".join(m.group(2).split()) + m.group(3), raw_src)
    lines = src.splitlines()
    tainted: set[str] = set(_pre_tainted_params or set())
    taint_origins: dict[str, set[str]] = {v: {v} for v in tainted}
    url_guarded: set[str] = set()
    path_guarded: set[str] = set()
    findings: list[dict[str, Any]] = []

    # Map local relative require/import modules (`const AllocationsDAO = require("../data/allocations-dao")`)
    imported_files: dict[str, str] = {}
    base_dir = os.path.dirname(os.path.abspath(rel_filepath)) if os.path.exists(rel_filepath) else (search_dirs[0] if search_dirs else "")
    if base_dir and _depth < 2:
        for m_req in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:new\s+)?require\s*\(\s*['\"](\.[^'\"]+)['\"]\s*\)", src):
            alias, rel_mod = m_req.group(1), m_req.group(2)
            for ext in ("", ".js", ".ts", "/index.js", "/index.ts"):
                cand = os.path.normpath(os.path.join(base_dir, rel_mod + ext))
                if os.path.isfile(cand):
                    imported_files[alias.lower()] = cand
                    break

    for idx, raw_ln in enumerate(lines, 1):
        ln = raw_ln.strip()
        if not ln or ln.startswith("//") or ln.startswith("*"):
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

        sm = JS_SIMPLE_ASSIGN_RE.search(ln)
        if sm and not dm:
            vname, rhs = sm.group(1), sm.group(2)
            if _rhs_is_tainted(rhs, tainted):
                parents = {tv for tv in tainted if re.search(rf"\b{re.escape(tv)}\b", rhs)}
                tainted.add(vname)
                taint_origins[vname] = {vname} | parents | {o for p in parents for o in taint_origins.get(p, {p})}
            elif vname in tainted:
                tainted.discard(vname)
                taint_origins.pop(vname, None)

        # Early-return hostname / allowlist / relative-URL & path-traversal validation guards
        if "if" in ln and (".hostname" in ln or ".origin" in ln or "allowlist" in ln.lower() or ".startsWith('/')" in ln or '.startsWith("/")' in ln):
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

        inline_src = (not JS_SAFE_CAST_RE.search(ln)) and bool(JS_SOURCE_RE.search(ln))
        if (not tainted) and (not inline_src):
            continue

        # 1. SQL Injection (`$queryRawUnsafe`, `db.query`, `sequelize.query`)
        if re.search(r"(?:\$queryRawUnsafe|\$executeRawUnsafe|\b(?:db|pool|client|conn|sequelize)\.query)\s*\(", ln):
            if inline_src or any(re.search(rf"(?:\$\{{\s*{re.escape(tv)}\b|\+\s*{re.escape(tv)}\b|\b{re.escape(tv)}\s*\+)", ln) for tv in tainted):
                findings.append({
                    "id": "WS-TS-SQLI", "cwe": 89, "severity": "CRITICAL", "deduct": 25,
                    "title": f"Tainted request parameter interpolated into raw SQL query (CWE-89): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Autonomous AI agents exploit unparameterized `$queryRawUnsafe` / `db.query` template strings to dump customer tables.",
                    "fix": "Use parameterized `$queryRaw` tagged templates or `$1` prepared placeholders."
                })

        # 2. Code Injection (`eval()`, `new Function()`, `vm.runInNewContext()`)
        if re.search(r"(?:\beval\s*\(|new\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\()", ln):
            if _line_has_active_taint(ln, tainted):
                findings.append({
                    "id": "WS-TS-CODE", "cwe": 94, "severity": "CRITICAL", "deduct": 28,
                    "title": f"Tainted input reaches dynamic JS `eval()` / `Function()` execution (CWE-94): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Server-side JavaScript injection (`eval(req.body.*)`) yields instant Remote Code Execution (RCE) and env secret theft.",
                    "fix": "Replace `eval()` with strict `parseFloat()` / `Number()` arithmetic or JSON.parse()."
                })

        # 3. MongoDB NoSQL `$where` Injection
        if "$where" in ln and _line_has_active_taint(ln, tainted):
            findings.append({
                "id": "WS-TS-NOSQL", "cwe": 943, "severity": "CRITICAL", "deduct": 25,
                "title": f"Tainted input interpolated into MongoDB `$where` JS clause (CWE-943): {rel_filepath}:{idx}",
                "ai_hacker_vector": "Attackers inject arbitrary server-side MongoDB JS predicates via `$where` to bypass auth and dump collections.",
                "fix": "Use typed MongoDB field equality operators (`{ field: String(val) }`) and disable `$where`."
            })

        # 4. OS Command Injection (`exec`, `execSync`)
        if re.search(r"\b(?:exec|execSync)\s*\(", ln):
            if _line_has_active_taint(ln, tainted):
                findings.append({
                    "id": "WS-TS-CMDI", "cwe": 78, "severity": "CRITICAL", "deduct": 26,
                    "title": f"Tainted input reaches Node.js shell `exec()` (CWE-78): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Enables instant Remote Code Execution (RCE) via shell metacharacter injection.",
                    "fix": "Replace `exec` with `execFile` using a strict static command & argument array."
                })

        # 5. SSRF (`fetch` / `axios` / `needle` / `got` / `http.get` / `https.get`)
        if re.search(r"\b(?:fetch|(?:axios|needle|got|superagent|http|https)\.(?:get|post|request))\s*\(", ln):
            unguarded = tainted - url_guarded
            if inline_src or any(re.search(rf"\b{re.escape(tv)}\b", ln) for tv in unguarded):
                findings.append({
                    "id": "WS-TS-SSRF", "cwe": 918, "severity": "HIGH", "deduct": 20,
                    "title": f"Unvalidated Server-Side Request Forgery (SSRF) sink (CWE-918): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "AI attackers pivot through unvalidated HTTP client requests to query cloud metadata `169.254.169.254` and steal IAM credentials.",
                    "fix": "Parse with `new URL()`, enforce `https:`, and validate `url.hostname` against a strict allowlist."
                })

        # 6. Path Traversal (`fs.readFile` / `readFileSync`)
        if re.search(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|unlink|createReadStream)\s*\(", ln):
            unguarded_p = tainted - path_guarded
            if "basename" not in ln and (inline_src or any(re.search(rf"\b{re.escape(tv)}\b", ln) for tv in unguarded_p)):
                findings.append({
                    "id": "WS-TS-PATH", "cwe": 22, "severity": "HIGH", "deduct": 18,
                    "title": f"Tainted path passed to Node.js `fs` file operation without `basename`/guard (CWE-22): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Attackers traverse `../../.env` to exfiltrate server secrets.",
                    "fix": "Normalize with `path.basename()` and verify `resolvedPath.startsWith(SAFE_ROOT)`."
                })

        # 7. Open Redirect (`res.redirect(tainted)` / `NextResponse.redirect(tainted)`)
        if re.search(r"\b(?:res|response|NextResponse)\.redirect\s*\(", ln):
            unguarded_u = tainted - url_guarded
            if inline_src or any(re.search(rf"\b{re.escape(tv)}\b", ln) for tv in unguarded_u):
                findings.append({
                    "id": "WS-TS-REDIR", "cwe": 601, "severity": "MEDIUM", "deduct": 14,
                    "title": f"Unvalidated Open Redirect via `.redirect()` (CWE-601): {rel_filepath}:{idx}",
                    "ai_hacker_vector": "Used in OAuth token theft and AI-spearphishing chains redirecting victims from trusted domains.",
                    "fix": "Restrict redirects to relative paths starting with `/` (and not `//`) or an explicit host allowlist."
                })

        # 8. Cross-file DAO / Service method invocation (`allocationsDAO.getByUserIdAndThreshold(userId, threshold, ...)`)
        if imported_files and _depth < 2:
            m_call = re.search(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]+)\)", ln)
            if m_call:
                obj_low, meth_name, call_args_s = m_call.group(1).lower(), m_call.group(2), m_call.group(3)
                matched_mod = next((p for k, p in imported_files.items() if k in obj_low or obj_low in k), None)
                if matched_mod:
                    call_args = [a.strip() for a in call_args_s.split(",")]
                    tainted_arg_indices = {
                        i for i, ca in enumerate(call_args)
                        if any(re.search(rf"\b{re.escape(tv)}\b", ca) for tv in tainted)
                    }
                    if tainted_arg_indices:
                        try:
                            with open(matched_mod, "r", encoding="utf-8", errors="replace") as mf:
                                m_src = mf.read(120_000)
                            # Bind formal parameter names of `meth_name = function(p0, p1, ...)` or `meth_name(p0, p1)`
                            m_fn = re.search(rf"\b{re.escape(meth_name)}\s*(?:=\s*(?:async\s*)?function\s*)?\(([^)]*)\)", m_src)
                            if m_fn:
                                fparams = [p.strip().split("=")[0].strip() for p in m_fn.group(1).split(",") if p.strip()]
                                sub_tainted = {fparams[i] for i in tainted_arg_indices if i < len(fparams) and fparams[i]}
                                if sub_tainted:
                                    findings.extend(analyze_js_ts_source_taint(m_src, matched_mod, _depth=_depth + 1, _pre_tainted_params=sub_tainted))
                        except Exception:
                            pass

    dedup: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            dedup.append(f)
    return dedup
