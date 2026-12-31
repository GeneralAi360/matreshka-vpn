import copy, json, subprocess, sys, unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from vpn_doctor import summarize, wg_rows
from peer_plan import compare, restore
from vpn_plan import Invalid
class Maintenance(unittest.TestCase):
    def setUp(self):
        self.d=json.loads((ROOT/"examples/lab.json").read_text())
        self.a={"latest-handshakes":{},"transfer":{},"allowed-ips":{}}
        import ipaddress
        n4=ipaddress.ip_network(self.d["tunnel_ipv4"]);n6=ipaddress.ip_network(self.d["tunnel_ipv6"])
        for x in self.d["devices"]:
            k=x["public_key"];self.a["latest-handshakes"][k]=["1000"];self.a["transfer"][k]=["1","1"];self.a["allowed-ips"][k]=[f"{n4[x['slot']]}/32,{n6[x['slot']]}/128"]
        self.b=copy.deepcopy(self.a)
        for k in self.b["transfer"]:self.b["transfer"][k]=["2","2"]
        self.key=self.d["devices"][0]["public_key"]
    def state(self):return summarize(self.d,self.a,self.b,1050)["peers"][0]["state"]
    def test_good(self):self.assertEqual(self.state(),"HANDSHAKE_AND_COUNTER_GROWTH")
    def test_none(self):
        self.b["latest-handshakes"][self.key]=["0"];self.assertEqual(self.state(),"NO_HANDSHAKE")
    def test_stale(self):
        self.b["latest-handshakes"][self.key]=["1"];self.assertEqual(self.state(),"STALE_OR_IDLE")
    def test_no_growth(self):
        self.b["transfer"][self.key]=["1","2"];self.assertEqual(self.state(),"TRAFFIC_NOT_PROVEN")
    def test_reset(self):
        self.b["transfer"][self.key]=["0","0"];self.assertEqual(self.state(),"COUNTERS_RESET_RECHECK")
    def test_wrong_allowed_ips(self):
        self.b["allowed-ips"][self.key]=["0.0.0.0/0"];self.assertEqual(self.state(),"ALLOWED_IPS_MISMATCH")
    def test_unknown_peer(self):
        self.b["transfer"]["foreign"]=["0","0"];self.assertTrue(summarize(self.d,self.a,self.b,1050)["registry_mismatch"])
    def test_redaction(self):
        r=json.dumps(summarize(self.d,self.a,self.b,1050));self.assertNotIn(self.key,r);self.assertNotIn(self.d["devices"][0]["name"],r)
    def test_probe_allowlist(self):
        with patch("vpn_doctor.subprocess.run") as run:
            with self.assertRaises(Invalid):wg_rows("dump")
            run.assert_not_called()
    def test_consent_entry(self):
        r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/vpn_doctor.py"),"status","--config",str(ROOT/"examples/lab.json")],capture_output=True,text=True)
        self.assertEqual(r.returncode,2);self.assertEqual(json.loads(r.stdout)["status"],"BLOCKED")
    def test_explain_entry(self):
        for symptom in ("no-handshake","no-traffic","dns","mtu","egress"):
            r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/vpn_doctor.py"),"explain","--symptom",symptom],capture_output=True,text=True)
            self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)["status"],"SUGGESTIONS_ONLY")
    def test_restore_same(self):
        self.assertEqual(restore(self.d,self.d)["secret_backup_integrity"],"NOT_RUN")
    def test_restore_mismatch(self):
        n=copy.deepcopy(self.d);n["devices"][0]["name"]="changed"
        with self.assertRaises(Invalid):restore(self.d,n)
    def new_key(self):
        import base64
        return base64.b64encode(bytes([239])*32).decode()
    def test_add(self):
        n=copy.deepcopy(self.d);n["devices"].append(dict(name="extra",slot=254,os="linux",public_key=self.new_key()))
        self.assertEqual(compare(self.d,n)["change"]["operation"],"ADD")
    def test_revoke(self):
        n=copy.deepcopy(self.d);n["devices"].pop()
        self.assertEqual(compare(self.d,n)["change"]["operation"],"REVOKE")
    def test_rotate(self):
        n=copy.deepcopy(self.d);n["devices"][0]["public_key"]=self.new_key()
        self.assertEqual(compare(self.d,n)["change"]["operation"],"ROTATE")
    def test_slot_reuse(self):
        n=copy.deepcopy(self.d);n["devices"][0]["name"]="extra";n["devices"][0]["public_key"]=self.new_key()
        with self.assertRaises(Invalid):compare(self.d,n)
    def test_nonpeer_change(self):
        n=copy.deepcopy(self.d);n["udp_port"]=12345
        with self.assertRaises(Invalid):compare(self.d,n)
    def test_both_changed(self):
        n=copy.deepcopy(self.d);n["devices"][0]["public_key"]=self.new_key();n["devices"].pop()
        with self.assertRaises(Invalid):compare(self.d,n)
    def test_lab_gate(self):
        import os
        e=dict(os.environ);e.pop("MATRESHKA_ISOLATED_LAB",None)
        r=subprocess.run([sys.executable,"-B",str(ROOT/"tests/netns_lab.py")],env=e,capture_output=True,text=True)
        self.assertEqual(r.returncode,2);self.assertIn("NOT_RUN",r.stdout)
if __name__=="__main__":unittest.main()
