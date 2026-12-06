"""Templates promoted from the US26 batch-3 shared labs (issue #79): static checks.

Run from the repo root: python3 -m unittest discover -s tests
No Docker here: each template's traces were produced and verified with cyberlab run on a Linux host.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "cyberlab")
LABS = os.path.join(SKILL, "assets", "labs")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import trace_doc  # noqa: E402
import verify  # noqa: E402

TEMPLATES = {"dns": ("dns-fastflux", "dns-benign"), "c2-http": ("faketls", "tls-benign", "sandcat", "sandcat-benign", "covenant", "msf-http", "regsvr32", "http-benign", "xmrig", "xmrig-benign"),
             "smtp-delivery": ("internal-phish", "phish-attachment", "email-enum", "email-bomb", "benign-mail"),
             "http-delivery": ("driveby-html-compiler", "driveby-exe-download", "webshell", "phish-link-download",
                               "benign-browse"),
             "ftp": ("ftp-c2-download", "ftp-lateral-upload", "ftp-lateral-download", "ftp-benign"),
             "tftp": ("tftp-os-image", "tftp-os-upload", "tftp-config"),
             "snmp": ("snmp-enum", "snmp-nms", "snmp-nms-public"),
             "samba-ad": ("dcsync", "psexec", "qwinsta", "trust-discovery", "share-removal", "smb-collection",
                          "smb-collection-benign", "winreg-modify", "winreg-query", "dcshadow", "gpo-discovery", "benign")}
TEST_NET = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def slurp(path, **kw):
    with open(path, encoding="utf-8", **kw) as fh:
        return fh.read()


def read(*parts):
    with open(os.path.join(LABS, *parts), encoding="utf-8") as fh:
        return fh.read()


class Batch3Templates(unittest.TestCase):
    def test_listed_with_every_mode(self):
        doc = slurp(os.path.join(SKILL, "references", "lab-authoring.md"))
        for t, modes in TEMPLATES.items():
            with self.subTest(template=t):
                compose = read(t, "docker-compose.yml")
                self.assertTrue(compose.startswith("# summary: "))
                for m in modes:
                    self.assertIn(m, compose.splitlines()[1])
                self.assertEqual(sorted(json.loads(read(t, "expect.json"))["traces"]), sorted(m + ".pcap" for m in modes))
                self.assertRegex(doc, r"(?m)^\| `%s` \| %s \|" % (re.escape(t), re.escape(", ".join(modes))))

    def test_isolated_network_on_a_test_net_subnet(self):
        for t in TEMPLATES:
            compose = read(t, "docker-compose.yml")
            with self.subTest(template=t):
                self.assertIn("internal: true", compose)
                self.assertIn('com.docker.network.bridge.inhibit_ipv4: "true"', compose)
                subnet = ipaddress.ip_network(re.search(r"subnet: ([0-9./]+)", compose).group(1))
                self.assertTrue(any(subnet.subnet_of(n) for n in TEST_NET))
                for forbidden in ("ports:", "privileged:", "network_mode: host"):
                    self.assertNotIn(forbidden, compose)

    def test_images_pinned_by_digest_and_packages_by_version(self):
        for t in TEMPLATES:
            for dirpath, _dirs, files in os.walk(os.path.join(LABS, t)):
                for f in files:
                    if f != "Dockerfile":
                        continue
                    text = slurp(os.path.join(dirpath, f))
                    with self.subTest(dockerfile=os.path.join(dirpath, f)):
                        self.assertRegex(text, r"(?m)^FROM \S+@sha256:[0-9a-f]{64}$")
                        if "apt-get install" in text:
                            pkgs = text.split("--no-install-recommends", 1)[1].split("&&", 1)[0].replace("\\", " ").split()
                            self.assertTrue(pkgs and all("=" in p for p in pkgs), pkgs)
            compose = read(t, "docker-compose.yml")
            for image in re.findall(r"(?m)^\s+image: (\S+)$", compose):
                if not image.startswith("${CYBERLAB_TOOLS"):
                    self.assertIn("@sha256:", image)

    def test_no_key_or_vendored_source_is_committed(self):
        for t in TEMPLATES:
            for dirpath, _dirs, files in os.walk(os.path.join(LABS, t)):
                for f in files:
                    text = slurp(os.path.join(dirpath, f), errors="replace")
                    with self.subTest(file=f):
                        self.assertNotIn("PRIVATE KEY", text)
                        self.assertFalse(f.endswith((".key", ".pem", ".go", ".c")))

    def test_documents_cover_every_trace(self):
        for t, modes in TEMPLATES.items():
            mission = read(t, "mission.md")
            mech = trace_doc.read_mechanism(os.path.join(LABS, t))
            for m in modes:
                with self.subTest(template=t, trace=m):
                    self.assertIn("- Traces: %s.pcap — " % m, mission)
                    self.assertTrue(mech["roles"].get(m + ".pcap"))
            for _section, lines in mech["blocks"]:
                self.assertEqual(trace_doc.mermaid_lint(lines), [])
            self.assertRegex(mission, r"(?m)^- Standards: T\d{4}")

    def test_reimplementations_carry_cited_fidelity_entries(self):
        exp = json.loads(read("c2-http", "expect.json"))
        self.assertEqual(exp["reimplementation"]["traces"],
                         ["faketls.pcap", "sandcat.pcap", "covenant.pcap", "msf-http.pcap", "xmrig.pcap"])
        entries = exp["fidelity"]["faketls.pcap"]
        self.assertGreaterEqual(len(entries), 8)
        for e in entries:
            self.assertEqual(verify.fidelity_problems(e), [], e)
            self.assertIn("raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/", e["source_url"])
        checks = {(e.get("field"), e["filter"]): e["check"] for e in entries}
        for field in ("tls.handshake.random", "tls.handshake.session_id",
                      "tls.handshake.extensions_key_share_key_exchange"):
            self.assertEqual(checks[(field, "tls.handshake.type == 2")], "not_all_zero")

    def test_faketls_server_and_client_use_random_fields_and_an_inert_shell(self):
        srv, cli = read("c2-http", "faketls_server.py"), read("c2-http", "faketls_client.py")
        self.assertEqual(srv.count("os.urandom(0x20)"), 3)
        self.assertIn("INERT-LAB: command not executed", srv)
        self.assertNotIn("subprocess", srv + cli)
        self.assertNotIn("os.system", srv + cli)
        self.assertIn("/etc/lab-tls/server.key", srv)   # made at image build (safety rule 5)
        for script in ("faketls_server.py", "faketls_client.py"):
            args = ["victim"] if script.endswith("client.py") else []
            p = subprocess.run([sys.executable, os.path.join(LABS, "c2-http", script)] + args + ["bogus"],
                               capture_output=True, text=True, timeout=10)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("unknown mode", p.stderr)

    def test_c2_http_pack_fixes_fidelity_and_inert(self):
        exp = json.loads(read("c2-http", "expect.json"))
        # the Sandcat beacon sends the default Chrome/60 User-Agent (sandcat.go), not Go-http-client
        sandcat = read("c2-http", "sandcat_agent.py")
        self.assertIn("Chrome/60.0.3112.113", sandcat)
        # the sent User-Agent is the Chrome/60 string, not Go's default (set via the UA constant)
        self.assertIn('UA = "Mozilla/5.0', sandcat)
        self.assertIn('add_header("User-Agent", UA)', sandcat)
        ua = {(e.get("field"), e["filter"]): e for e in exp["fidelity"]["sandcat.pcap"]}
        self.assertEqual(ua[("http.user_agent", 'http.request.method == "POST" && http.request.uri == "/beacon"')]["check"], "matches_regex")
        # the Metasploit stager URI is >= 5 base64url chars with checksum8 == 92 (not the bundle's 4-char /aaa9)
        msf = read("c2-http", "msf_http_client.py")
        self.assertIn('STAGER_URI = "/C96QY"', msf)
        seg = "C96QY"
        self.assertGreaterEqual(len(seg), 5)
        self.assertEqual(sum(seg.encode()) % 256, 92)
        lm = {(e.get("field"), e["check"]): e for e in exp["fidelity"]["msf-http.pcap"]}
        self.assertEqual(lm[("http.request.uri", "length_min")]["expected"], 6)
        for e in exp["fidelity"]["msf-http.pcap"]:
            self.assertIn("/metasploit-framework/blob/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/", e["source_url"])
        for e in exp["fidelity"]["covenant.pcap"]:
            self.assertIn("/Covenant/blob/15b1fad37f29affb75c4652566d0123c20d5afd9/", e["source_url"])
        for e in exp["fidelity"]["xmrig.pcap"]:
            self.assertIn("/xmrig/blob/05dd6dcc406799ba21914c2384f51cb2d59b45ce/", e["source_url"])
        # regsvr32 is a technique reproduction: no fidelity entries, not a reimplementation trace
        self.assertNotIn("regsvr32.pcap", exp["reimplementation"]["traces"])
        self.assertNotIn("regsvr32.pcap", exp["fidelity"])
        # every pack server/client executes nothing and runs no shell
        for f in ("c2server.py", "sandcat_agent.py", "http_replay.py", "msf_http_client.py",
                  "xmrig_server.py", "xmrig_client.py"):
            text = read("c2-http", f)
            for bad in ("subprocess", "os.system", "os.popen", "pty.spawn", "exec("):
                self.assertNotIn(bad, text, (f, bad))
        # the nginx scriptlet response is inert
        self.assertIn("CYBERLAB-INERT-SCT-DO-NOT-RUN", read("c2-http", "nginx.conf"))
        # the shared generator dispatcher fails an unknown mode and never falls back
        p = subprocess.run(["sh", os.path.join(LABS, "c2-http", "gen.sh"), "198.51.100.34", "bogus"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)

    def test_smtp_enum_reimplementation_fidelity_and_inert(self):
        exp = json.loads(read("smtp-delivery", "expect.json"))
        self.assertEqual(exp["reimplementation"]["traces"], ["email-enum.pcap"])
        self.assertIn("rapid7/metasploit-framework", exp["reimplementation"]["tool"])
        entries = exp["fidelity"]["email-enum.pcap"]
        self.assertGreaterEqual(len(entries), 8)
        for e in entries:
            self.assertEqual(verify.fidelity_problems(e), [], e)
            self.assertIn("/metasploit-framework/blob/8c48123e24cfe3db051b70715039cb29c9e6501d/", e["source_url"])
        # email-enum asserts no DATA is sent (enumeration only)
        checks = {(e.get("field"), e["filter"]): e["check"] for e in entries}
        self.assertEqual(checks[(None, 'smtp.req.command == "DATA"')], "absent")
        self.assertEqual(checks[(None, 'smtp.req.command == "HELO"')], "present")
        # the enumeration client executes nothing
        enum = read("smtp-delivery", "client-image", "smtp_enum.py")
        for bad in ("subprocess", "os.system", "os.popen", "pty.spawn"):
            self.assertNotIn(bad, enum)
        # unknown mode fails, never falls back
        p = subprocess.run(["bash", os.path.join(LABS, "smtp-delivery", "client-image", "run.sh"), "victim", "bogus"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)

    def test_http_delivery_inert_and_unknown_mode(self):
        exp = json.loads(read("http-delivery", "expect.json"))
        # http-delivery reproduces documented techniques, not a specific tool's bytes: no reimplementation block
        self.assertNotIn("reimplementation", exp)
        self.assertNotIn("fidelity", exp)
        # the web shell executes nothing: it ignores the request and echoes one fixed string
        cgi = read("http-delivery", "victim-image", "cgi", "shell.cgi")
        self.assertIn("uid=0(root)", cgi)
        for bad in ("QUERY_STRING", "eval", "os.system", "subprocess", "$(", chr(96)):
            self.assertNotIn(bad, cgi)
        # the delivered executables are inert MZ stubs built at image time, never committed as files
        victim_df = read("http-delivery", "victim-image", "Dockerfile")
        self.assertIn("INERT lab stub", victim_df)
        for f in ("payload.exe", "invoice.pdf.exe"):
            self.assertFalse(os.path.exists(os.path.join(LABS, "http-delivery", "victim-image", "site", f)))
        # benign-browse asserts no attack marker
        benign = {e["filter"]: e for e in exp["traces"]["benign-browse.pcap"]}
        self.assertEqual(benign['http.request.uri contains ".exe"']["max"], 0)
        self.assertEqual(benign['frame contains "cmd="']["max"], 0)
        # unknown mode fails, never falls back
        p = subprocess.run(["bash", os.path.join(LABS, "http-delivery", "client-image", "run.sh"), "victim", "bogus"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)

    def test_ftp_msf_server_fidelity_inert_and_unknown_mode(self):
        exp = json.loads(read("ftp", "expect.json"))
        self.assertEqual(exp["reimplementation"]["traces"], ["ftp-c2-download.pcap"])
        entries = exp["fidelity"]["ftp-c2-download.pcap"]
        self.assertGreaterEqual(len(entries), 12)
        for e in entries:
            self.assertEqual(verify.fidelity_problems(e), [], e)
            self.assertIn("/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/", e["source_url"])
        # the module reuses one OS-chosen passive port per client; the bundle's fixed range is gone
        c2 = {(e["filter"], e.get("distinct")): e for e in exp["traces"]["ftp-c2-download.pcap"]}
        self.assertEqual(c2[("ftp.response.code == 227", "ftp.passive.port")]["max"], 1)
        srv = read("ftp", "server-image", "msf_ftp_server.py")
        self.assertIn('s.bind(("0.0.0.0", 0))', srv)
        self.assertNotIn("30020", srv)
        self.assertIn('[".", ".."] + os.listdir(pwd)', srv)
        # the servers execute nothing; the transferred tool is an inert MZ stub made at image build
        for f in ("msf_ftp_server.py", "mkfiles.py"):
            text = read("ftp", "server-image", f)
            for bad in ("subprocess", "os.system", "os.popen", "pty.spawn", "exec("):
                self.assertNotIn(bad, text)
        self.assertIn("LAB-INERT-STUB", read("ftp", "server-image", "mkfiles.py"))
        self.assertFalse(any(f.endswith(".exe") for _d, _s, fs in os.walk(os.path.join(LABS, "ftp")) for f in fs))
        benign = {e["filter"]: e for e in exp["traces"]["ftp-benign.pcap"]}
        self.assertEqual(benign['ftp.request.arg contains ".exe"']["max"], 0)
        # unknown mode fails before sending anything
        p = subprocess.run(["bash", os.path.join(LABS, "ftp", "client-image", "gen.sh"), "victim", "bogus"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)

    def test_tftp_real_tools_inert_and_unknown_mode(self):
        exp = json.loads(read("tftp", "expect.json"))
        # both ends are the real tftp-hpa tools: no reimplementation, no fidelity block
        self.assertNotIn("reimplementation", exp)
        self.assertNotIn("fidelity", exp)
        # the images are trimmed to tftpd-hpa / tftp-hpa; no interpreter is installed
        for img, pkg in (("server-image", "tftpd-hpa="), ("client-image", "tftp-hpa=")):
            df = read("tftp", img, "Dockerfile")
            self.assertIn(pkg, df)
            self.assertNotIn("python3", df)
        # the "OS image" is inert filler written at build, never committed; the overwrite needs a world-writable file
        mk = read("tftp", "server-image", "mkfiles.sh")
        self.assertIn("LAB-INERT-OS-IMAGE", mk)
        self.assertIn("chmod 0666", mk)
        self.assertFalse(any(f.endswith(".bin") for _d, _s, fs in os.walk(os.path.join(LABS, "tftp")) for f in fs))
        # the benign trace asserts no image and no write
        benign = {e["filter"]: e for e in exp["traces"]["tftp-config.pcap"]}
        self.assertEqual(benign["tftp.opcode == 2"]["max"], 0)
        self.assertEqual(benign['frame contains "LAB-INERT-OS-IMAGE"']["max"], 0)
        # unknown mode fails before sending anything
        p = subprocess.run(["bash", os.path.join(LABS, "tftp", "client-image", "gen.sh"), "victim", "bogus"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)

    def test_snmp_enum_reimplementation_fidelity_and_unknown_mode(self):
        exp = json.loads(read("snmp", "expect.json"))
        self.assertEqual(exp["reimplementation"]["traces"], ["snmp-enum.pcap"])
        entries = exp["fidelity"]["snmp-enum.pcap"]
        self.assertGreaterEqual(len(entries), 30)
        for e in entries:
            self.assertEqual(verify.fidelity_problems(e), [], e)
            self.assertIn("/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/", e["source_url"])
        checks = {(e.get("field"), e["filter"], e.get("occurrence")): e for e in entries}
        first = checks[("snmp.name", "snmp.data == 0", "first")]
        self.assertEqual((first["expected"], first["source_lines"]), ("1.3.6.1.2.1.1.5.0", "51"))
        self.assertEqual(checks[("snmp.request_id", "snmp.data == 0 || snmp.data == 1", None)]["check"], "not_all_zero")
        # the bundle's departures are gone: no row cap, no fixed request-id seed, a timeout ends the run
        gen = read("snmp", "client-image", "snmp_enum_reimpl.py")
        self.assertNotIn("MAXROWS", gen)
        self.assertNotIn("random.Random", gen)
        self.assertIn("os.urandom", gen)
        self.assertIn("raise RequestTimeout", gen)
        for bad in ("subprocess", "os.system", "os.popen", "pty.spawn", "exec("):
            self.assertNotIn(bad, gen)
        # the images are trimmed to snmpd / snmp tools + python3
        self.assertIn("snmpd=", read("snmp", "server-image", "Dockerfile"))
        self.assertNotIn("python3", read("snmp", "server-image", "Dockerfile"))
        self.assertIn("snmp=", read("snmp", "client-image", "Dockerfile"))
        # the benign traces assert no walk
        for t in ("snmp-nms.pcap", "snmp-nms-public.pcap"):
            benign = {e["filter"]: e for e in exp["traces"][t]}
            self.assertEqual(benign["snmp.data == 1 || snmp.data == 5"]["max"], 0)
        p = subprocess.run(["bash", os.path.join(LABS, "snmp", "client-image", "gen.sh"), "victim", "bogus"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)

    def test_dns_rotation_and_unknown_mode(self):
        entry = read("dns", "server-image", "entrypoint.sh")
        self.assertIn("nsupdate -l", entry)
        self.assertIn("update add www.flux.invalid 30 A 203.0.113.", entry)
        p = subprocess.run(["sh", os.path.join(LABS, "dns", "client-image", "gen.sh"), "198.51.100.130", "bogus"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)


    def test_samba_ad_reimplementation_fidelity_inert_and_unknown_mode(self):
        exp = json.loads(read("samba-ad", "expect.json"))
        # the two Windows-only reproductions are reimplementation traces; the real-tool/real-protocol modes are not
        self.assertEqual(exp["reimplementation"]["traces"], ["dcshadow.pcap", "winreg-modify.pcap"])
        self.assertIn("fortra/impacket", exp["reimplementation"]["tool"] + exp["reimplementation"]["source"])
        for trace in ("dcshadow.pcap", "winreg-modify.pcap"):
            entries = exp["fidelity"][trace]
            self.assertGreaterEqual(len(entries), 3)
            for e in entries:
                self.assertEqual(verify.fidelity_problems(e), [], e)
        # the DCShadow opnum-5 marker cites the Wireshark DRSUAPI dissector; the WINREG opnums cite impacket rrp.py
        dc = {e["filter"]: e for e in exp["fidelity"]["dcshadow.pcap"]}
        self.assertIn("packet-dcerpc-drsuapi.c", dc["drsuapi.opnum == 5"]["source_url"])
        self.assertIn("/fortra/impacket/blob/db53482dc864fec69156898d52c1b595a777ca9a/",
                      dc["dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2"]["source_url"])
        wr = {e["filter"]: e for e in exp["fidelity"]["winreg-modify.pcap"]}
        for flt in ("winreg.opnum == 6", "winreg.opnum == 22"):
            self.assertIn("/fortra/impacket/blob/db53482dc864fec69156898d52c1b595a777ca9a/", wr[flt]["source_url"])
        # benign asserts none of the attack markers
        benign = {e["filter"]: e for e in exp["traces"]["benign.pcap"]}
        self.assertEqual(benign["drsuapi.opnum == 5"]["max"], 0)
        self.assertEqual(benign["svcctl.opnum == 12"]["max"], 0)
        self.assertEqual(benign["dcerpc.cn_bind_to_uuid == 338cd001-2244-31f1-aaaa-900038001003"]["max"], 0)
        # the small impacket-driven clients execute no shell; no impacket source is vendored
        for f in ("drsuapi_dcshadow.py", "winreg_modify.py", "drsuapi_getncchanges.py"):
            text = read("samba-ad", "client-image", f)
            for bad in ("subprocess", "os.system", "os.popen", "pty.spawn", "exec("):
                self.assertNotIn(bad, text, (f, bad))
        # unknown mode fails fast (before waiting for the DC) and never falls back
        p = subprocess.run(["bash", os.path.join(LABS, "samba-ad", "client-image", "run.sh"), "victim", "bogus"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode", p.stderr)


if __name__ == "__main__":
    unittest.main()
