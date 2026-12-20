# -*- coding: utf-8 -*-
"""
WebShield Pro v2.0 — Standard JSON-RPC 2.0 MCP Server (stdio)
Enables AI IDEs (Claude Code, Cursor, Cline) & Apify Agents to run authorized pre-deploy
privacy & anti-AI-hacker audits and generate Cloudflare/Nginx/GDPR/PDPO hardening packs.
"""
import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from webshield_pro import audit_local_web_project, audit_passive_http_posture, generate_remediation_pack

TOOLS = [
    {
        "name": "audit_passive_website_headers",
        "description": "Authorized passive HTTP header, cookie & DNS posture audit mapped to EU GDPR, US CCPA/OWASP, SG PDPA & HK PDPO 48h.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "headers": {"type": "object"},
                "set_cookies": {"type": "array", "items": {"type": "string"}},
                "target_label": {"type": "string"},
                "owner_authorized": {"type": "boolean"}
            },
            "required": ["headers", "owner_authorized"]
        }
    },
    {
        "name": "audit_local_webapp_directory",
        "description": "100% offline pre-deploy scan of Next.js/React/WordPress/API folders for exposed secrets, sourcemaps & unauthenticated APIs.",
        "inputSchema": {
            "type": "object",
            "properties": {"project_dir": {"type": "string"}},
            "required": ["project_dir"]
        }
    }
]


def handle_rpc(req: dict) -> dict | None:
    method = req.get("method")
    rid = req.get("id")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0", "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "webshield-pro-global-mcp", "version": "2.0.0"}
            }
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        tname = params.get("name")
        args = params.get("arguments", {})
        try:
            if tname == "audit_passive_website_headers":
                rep = audit_passive_http_posture(
                    args.get("headers", {}),
                    set_cookies=args.get("set_cookies", []),
                    target_label=str(args.get("target_label", "authorized-domain")),
                    owner_authorized=bool(args.get("owner_authorized", False))
                )
                pack = generate_remediation_pack(rep)
                rep["cloudflare_waf_preview"] = json.loads(pack["cloudflare_anti_ai_waf_rules.json"])
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
            if tname == "audit_local_webapp_directory":
                rep = audit_local_web_project(str(args.get("project_dir", ".")))
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
        except PermissionError as pe:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": str(pe)}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def _read_rpc_message() -> dict | None:
    line = sys.stdin.readline()
    if not line:
        return None
    stripped = line.strip()
    if not stripped:
        return {}
    if stripped.lower().startswith("content-length:"):
        length = int(stripped.split(":", 1)[1].strip())
        while True:
            hdr = sys.stdin.readline()
            if not hdr or hdr in ("\r\n", "\n"):
                break
        body = sys.stdin.read(length)
        return json.loads(body) if body else None
    return json.loads(stripped)


def mcp_main() -> None:
    while True:
        msg = _read_rpc_message()
        if msg is None:
            break
        if not msg:
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    mcp_main()
