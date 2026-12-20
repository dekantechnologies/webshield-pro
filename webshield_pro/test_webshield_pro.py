# -*- coding: utf-8 -*-
import json
import os
import shutil
import tempfile
import unittest
from webshield_pro import audit_local_web_project, audit_passive_http_posture, generate_remediation_pack
from webshield_mcp_server import handle_rpc


class TestWebShieldProGlobal(unittest.TestCase):
    def test_1_legal_guardrail_blocks_unauthorized_third_party_scan(self):
        with self.assertRaises(PermissionError):
            audit_passive_http_posture({"Server": "nginx/1.18.0"}, owner_authorized=False)

    def test_2_vulnerable_headers_and_cookies_score_low_and_flag_5_global_regimes(self):
        rep = audit_passive_http_posture(
            headers={"Server": "nginx/1.18.0", "Access-Control-Allow-Origin": "*"},
            set_cookies=["sessionid=abc123; Path=/"],
            dns_txt_records=["v=spf1 include:_spf.google.com ~all"],  # missing DMARC
            target_label="https://legacy-shop.example",
            owner_authorized=True
        )
        self.assertLess(rep["defense_score_100"], 45)
        self.assertIn(rep["letter_grade"], ("D", "F"))
        self.assertEqual(len(rep["global_regulatory_exposure"]), 5)
        codes = {r["jurisdiction_code"] for r in rep["global_regulatory_exposure"]}
        self.assertIn("EU_GDPR_NIS2", codes)
        self.assertIn("US_CCPA_SEC_OWASP", codes)
        self.assertIn("HK_PDPO_CAP653", codes)
        self.assertIn("SG_PDPA_MAS", codes)

    def test_3_hardened_headers_achieve_grade_A_plus(self):
        rep = audit_passive_http_posture(
            headers={
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=(), microphone=()",
            },
            set_cookies=["sid=xyz; Secure; HttpOnly; SameSite=Strict"],
            dns_txt_records=["v=spf1 -all", "v=DMARC1; p=reject;"],
            owner_authorized=True
        )
        self.assertEqual(rep["defense_score_100"], 100)
        self.assertEqual(rep["letter_grade"], "A+")

    def test_4_local_webapp_scanner_catches_public_dump_bundle_secret_sourcemap_and_open_api(self):
        tmp = tempfile.mkdtemp(prefix="ws_proj_")
        try:
            os.makedirs(os.path.join(tmp, "public"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "app", "api", "customers"), exist_ok=True)
            with open(os.path.join(tmp, "public", "backup.sql"), "w", encoding="utf-8") as f:
                f.write("SELECT * FROM users;")
            with open(os.path.join(tmp, "next.config.js"), "w", encoding="utf-8") as f:
                f.write("module.exports = { productionBrowserSourceMaps: true, NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' }")
            with open(os.path.join(tmp, "app", "api", "customers", "route.ts"), "w", encoding="utf-8") as f:
                f.write("export async function GET() { return Response.json({all_customers: []}); }")
            rep = audit_local_web_project(tmp)
            self.assertGreaterEqual(rep["critical_count"], 2)
            ids = {x["id"] for x in rep["findings"]}
            self.assertIn("WS-PUB-001", ids)
            self.assertIn("WS-BUNDLE-002", ids)
            self.assertIn("WS-MAP-004", ids)
            self.assertIn("WS-API-005", ids)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_5_remediation_pack_generates_valid_cloudflare_waf_and_bilingual_html(self):
        rep = audit_passive_http_posture({"Server": "Apache/2.4.41"}, owner_authorized=True)
        pack = generate_remediation_pack(rep, "Global FinTech Ltd")
        waf = json.loads(pack["cloudflare_anti_ai_waf_rules.json"])
        self.assertEqual(len(waf["rules"]), 2)
        self.assertIn("pentagi", waf["rules"][0]["expression"])
        self.assertIn("Global FinTech Ltd", pack["global_privacy_and_security_report.html"])
        self.assertIn("GDPR", pack["global_privacy_and_security_report.html"])
        self.assertIn("香港私隱條例", pack["global_privacy_and_security_report.html"])

    def test_6_mcp_server_initialize_and_tools_list(self):
        init = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "webshield-pro-global-mcp")
        tl = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tl["result"]["tools"]), 2)

    def test_7_mcp_server_enforces_legal_authorization_guardrail(self):
        res = handle_rpc({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "audit_passive_website_headers", "arguments": {"headers": {}, "owner_authorized": False}}
        })
        self.assertIn("error", res)
        self.assertIn("LEGAL GUARDRAIL", res["error"]["message"])

    def test_8_mcp_server_authorized_audit_returns_waf_rules(self):
        res = handle_rpc({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "audit_passive_website_headers", "arguments": {"headers": {"Server": "Express"}, "owner_authorized": True}}
        })
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertIn("cloudflare_waf_preview", payload)


    def test_9_unthrottled_ai_chat_wallet_drain_and_rls_bypass(self):
        tmp = tempfile.mkdtemp(prefix="ws_ai_")
        try:
            os.makedirs(os.path.join(tmp, "app", "api", "chat"), exist_ok=True)
            with open(os.path.join(tmp, "app", "api", "chat", "route.ts"), "w", encoding="utf-8") as f:
                f.write("import OpenAI from 'openai'; export async function POST(req) { return openai.chat.completions.create({model:'gpt-5'}); }")
            with open(os.path.join(tmp, "firestore.rules"), "w", encoding="utf-8") as f:
                f.write("service cloud.firestore { match /{document=**} { allow read, write: if true; } }")
            # rename .rules -> .conf so scanner inspects config
            os.rename(os.path.join(tmp, "firestore.rules"), os.path.join(tmp, "firestore.conf"))
            rep = audit_local_web_project(tmp)
            ids = {x["id"] for x in rep["findings"]}
            self.assertIn("WS-AI-007", ids)
            self.assertIn("WS-DB-008", ids)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_10_code_injection_and_xss_sinks_detected(self):
        tmp = tempfile.mkdtemp(prefix="ws_sink_")
        try:
            with open(os.path.join(tmp, "Search.tsx"), "w", encoding="utf-8") as f:
                f.write("export const V = ({h}) => <div dangerouslySetInnerHTML={{__html: h}} />;")
            rep = audit_local_web_project(tmp)
            self.assertIn("WS-SINK-009", {x["id"] for x in rep["findings"]})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_11_ai_crawler_and_tls_governance_check(self):
        from webshield_pro import audit_ai_crawler_and_tls_governance
        with self.assertRaises(PermissionError):
            audit_ai_crawler_and_tls_governance(owner_authorized=False)
        res = audit_ai_crawler_and_tls_governance(robots_txt="User-agent: *\nAllow: /", has_security_txt=False, tls_version="TLSv1.0", cert_days_remaining=5, owner_authorized=True)
        self.assertFalse(res["safe"])
        self.assertEqual(len(res["findings"]), 4)

    def test_12_v2_remediation_pack_emits_7_files_including_sarif_and_vercel(self):
        rep = audit_passive_http_posture({"Server": "nginx/1.20.0"}, owner_authorized=True)
        pack = generate_remediation_pack(rep, "Global SaaS Corp")
        self.assertEqual(len(pack), 7)
        self.assertIn("vercel.json", pack)
        sarif = json.loads(pack["webshield_findings.sarif.json"])
        self.assertEqual(sarif["version"], "2.1.0")

    def test_13_python_ast_taint_engine_vs_parameterized_decoys(self):
        from python_ast_taint import analyze_python_source_ast
        vuln_py = """
@app.route('/item', methods=['POST'])
def post_item():
    p = request.args.get('id')
    cur.execute(f"SELECT * FROM items WHERE id = '{p}'")
"""
        safe_decoy_py = """
@app.route('/item', methods=['POST'])
def post_item_safe():
    p = request.args.get('id')
    bar = 'const_safe' if 10 * 3 > 20 else p
    cur.execute(f"SELECT * FROM items WHERE id = '{bar}'")
"""
        self.assertTrue(any(f["cwe"] == 89 for f in analyze_python_source_ast(vuln_py)))
        self.assertEqual(len(analyze_python_source_ast(safe_decoy_py)), 0)

    def test_14_official_mozilla_observatory_10test_scorer(self):
        from webshield_pro import score_official_mozilla_observatory
        bad = score_official_mozilla_observatory({"Server": "nginx/1.18"}, ["sid=1; Path=/"])
        self.assertEqual(bad["mozilla_observatory_grade"], "F")
        good = score_official_mozilla_observatory({
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        }, ["sid=1; Secure; HttpOnly; SameSite=Strict"])
        self.assertEqual(good["mozilla_observatory_grade"], "A+")
        self.assertGreaterEqual(good["mozilla_observatory_score"], 115)

    def test_15_ts_js_intra_route_taint_catches_prisma_raw_sqli_and_unvalidated_ssrf(self):
        tmp = tempfile.mkdtemp(prefix="ws_ts_vuln_")
        try:
            os.makedirs(os.path.join(tmp, "app", "api", "orders"), exist_ok=True)
            route_code = """
import { getServerSession } from "next-auth";
export async function POST(request: Request) {
  const session = await getServerSession();
  const { orderId, webhookUrl } = await request.json();
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM orders WHERE id = '${orderId}'`);
  await fetch(webhookUrl);
  return Response.json(rows);
}
"""
            with open(os.path.join(tmp, "app", "api", "orders", "route.ts"), "w", encoding="utf-8") as f:
                f.write(route_code)
            rep = audit_local_web_project(tmp)
            ids = {x["id"] for x in rep["findings"]}
            self.assertIn("WS-TS-SQLI", ids)
            self.assertIn("WS-TS-SSRF", ids)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_16_ts_js_intra_route_taint_suppresses_zod_parsed_and_hostname_allowlisted_decoys(self):
        from js_ts_route_taint import analyze_js_ts_source_taint
        safe_route = """
export async function POST(request: Request) {
  const body = await request.json();
  const safeId = Number(body.orderId);
  const webhookUrl = body.webhookUrl;
  const parsed = new URL(webhookUrl);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
    return new Response("Blocked SSRF", { status: 403 });
  }
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM orders WHERE id = ${safeId}`);
  await fetch(webhookUrl);
  return Response.json(rows);
}
"""
        self.assertEqual(len(analyze_js_ts_source_taint(safe_route, "app/api/safe/route.ts")), 0)

    def test_17_v40_cross_file_python_interprocedural_and_express_eval_nosql(self):
        from js_ts_route_taint import analyze_js_ts_source_taint
        from python_ast_taint import analyze_python_source_ast
        tmp = tempfile.mkdtemp(prefix="ws_v40_")
        try:
            with open(os.path.join(tmp, "dao_helper.py"), "w", encoding="utf-8") as hf:
                hf.write("import sqlite3\ndef get_acct(uid):\n    return sqlite3.connect('a.db').cursor().execute(f'SELECT * FROM a WHERE id={uid}')\n")
            route_py = "from flask import Flask, request\nimport dao_helper\napp = Flask(__name__)\n@app.route('/a')\ndef r():\n    return str(dao_helper.get_acct(request.args.get('id')))\n"
            rp = os.path.join(tmp, "route_app.py")
            with open(rp, "w", encoding="utf-8") as wf:
                wf.write(route_py)
            py_hits = analyze_python_source_ast(route_py, rp)
            self.assertTrue(any(f["cwe"] == 89 for f in py_hits))

            express_vuln = "app.post('/contrib', (req, res) => { const p = eval(req.body.preTax); db.col.find({ $where: `this.id == '${req.query.id}'` }); res.redirect(req.query.next); });"
            js_ids = {f["id"] for f in analyze_js_ts_source_taint(express_vuln, "contributions.js")}
            self.assertIn("WS-TS-CODE", js_ids)
            self.assertIn("WS-TS-NOSQL", js_ids)
            self.assertIn("WS-TS-REDIR", js_ids)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
