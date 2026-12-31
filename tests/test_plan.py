import copy, json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from vpn_plan import plan, Invalid
BASE=json.loads((ROOT/"examples/lab.json").read_text())

class TestPlan(unittest.TestCase):
    def setUp(self): self.d=copy.deepcopy(BASE)
    def reject(self): 
        with self.assertRaises(Invalid): plan(self.d)
    def test_full_routes(self):
        p=plan(self.d); self.assertEqual(p["status"],"OFFLINE_PLAN_VALID")
        self.assertFalse(p["deployment_authorized"]);self.assertEqual(p["live_checks"],"NOT_RUN")
        for c in p["clients"]:self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0",c["template"])
    def test_server_specific_routes(self):
        p=plan(self.d)["server_template"]
        self.assertIn("10.72.19.2/32, fd12:3456:789a:1::2/128",p)
        self.assertNotIn("0.0.0.0/0",p)
        self.assertNotIn("PostUp",p)
    def test_placeholders(self):
        p=plan(self.d);self.assertIn("PRIVATE_KEY_REQUIRED",p["server_template"])
        self.assertIn("PRIVATE_KEY_REQUIRED",p["clients"][0]["template"])
    def test_actual_profile_refuses_doc_ip(self): self.d["environment"]="operator";self.reject()
    def test_private_endpoint(self): self.d["endpoint"]="192.168.0.1";self.reject()
    def test_multicast_endpoint(self): self.d["endpoint"]="224.0.0.1";self.reject()
    def test_endpoint_injection(self): self.d["endpoint"]="1.2.3.4\nPostUp=x";self.reject()
    def test_port_bool(self): self.d["udp_port"]=True;self.reject()
    def test_port_range(self): self.d["udp_port"]=70000;self.reject()
    def test_overlap4(self): self.d["existing_networks"].append("10.0.0.0/8");self.reject()
    def test_overlap6(self): self.d["existing_networks"].append("fd12:3456:789a::/48");self.reject()
    def test_nonprivate4(self): self.d["tunnel_ipv4"]="8.8.8.0/24";self.reject()
    def test_ipv6_global(self): self.d["tunnel_ipv6"]="2001:db8::/64";self.reject()
    def test_no_recovery(self): self.d["recovery_console"]=False;self.reject()
    def test_unknown_firewall(self): self.d["firewall"]="nft";self.reject()
    def test_key_duplicate(self): self.d["devices"][1]["public_key"]=self.d["server_public_key"];self.reject()
    def test_slot_duplicate(self): self.d["devices"][1]["slot"]=2;self.reject()
    def test_name_duplicate(self): self.d["devices"][1]["name"]="laptop";self.reject()
    def test_key_invalid(self): self.d["server_public_key"]="secret";self.reject()
    def test_secret_field(self): self.d["private_key"]="DO_NOT_PRINT";self.reject()
    def test_ipv6_policy(self): self.d["ipv6_policy"]="allow-direct";self.reject()
    def test_dns_local(self): self.d["dns_ipv4"]=["127.0.0.1"];self.reject()
    def test_default_overlap_input(self): self.d["existing_networks"].append("0.0.0.0/0");self.reject()
    def test_os_unknown(self): self.d["devices"][0]["os"]="other";self.reject()
    def test_label_injection(self): self.d["devices"][0]["name"]="x\nPostUp = x";self.reject()
    def test_50_limit(self): self.d["devices"]*=26;self.reject()
    def test_cli_secret_not_printed(self):
        self.d["private_key"]="DO_NOT_PRINT"
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/"bad.json"; f.write_text(json.dumps(self.d))
            before=f.read_bytes()
            proc=subprocess.run([sys.executable,str(ROOT/"scripts/vpn_plan.py"),"plan","--config",str(f)],capture_output=True,text=True)
            self.assertEqual(proc.returncode,2);self.assertNotIn("DO_NOT_PRINT",proc.stdout+proc.stderr)
            self.assertEqual(f.read_bytes(),before)
    def test_cli_duplicate_json(self):
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/"bad.json";f.write_text('{"endpoint":"a","endpoint":"b"}')
            proc=subprocess.run([sys.executable,str(ROOT/"scripts/vpn_plan.py"),"plan","--config",str(f)],capture_output=True,text=True)
            self.assertEqual(proc.returncode,2)
if __name__=="__main__": unittest.main()
