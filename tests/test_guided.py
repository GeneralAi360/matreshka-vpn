import copy, json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from vpn_plan import Invalid
from ufw_candidate import generate
from server_config import make_config, read_private
from server_check import evaluate
BASE=json.loads((ROOT/"examples/lab.json").read_text())
def operator():
    d=copy.deepcopy(BASE);d["environment"]="operator";d["endpoint"]="8.8.8.8"
    d["dns_ipv4"]=["1.1.1.1"]
    return d
def fixture(prefix):
    return f"# fixture\n*filter\n:{prefix}-input - [0:0]\n:{prefix}-forward - [0:0]\n-A {prefix}-input -i lo -j ACCEPT\n-A {prefix}-forward -m conntrack --ctstate ESTABLISHED -j ACCEPT\nCOMMIT\n"
class Guided(unittest.TestCase):
    def wizard(self,answers,output=None):
        argv=[sys.executable,str(ROOT/"scripts/vpn_wizard.py")]
        if output:argv.extend(["--output",str(output)])
        return subprocess.run(argv,input="\n".join(answers)+"\n",text=True,capture_output=True,timeout=10)
    def good(self):
        d=operator()
        return ["да","да","да",d["endpoint"],"51820","да","192.168.0.0/24",
                "10.72.19.0/24","fd12:3456:789a:1::/64","да","1.1.1.1",
                d["server_public_key"],"1","my-mac","macos",d["devices"][0]["public_key"]]
    def test_wizard_valid(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"plan.json"
            r=self.wizard(self.good(),path)
            self.assertEqual(r.returncode,0,r.stderr+r.stdout)
            self.assertIn("OFFLINE_PLAN_VALID",r.stdout)
            self.assertIn('"deployment_authorized": false',r.stdout)
            self.assertEqual(json.loads(path.read_text())["devices"][0]["os"],"macos")
    def test_wizard_missing_vps(self):
        r=self.wizard(["нет"]);self.assertEqual(r.returncode,2);self.assertIn("NEED_VPS_SETUP",r.stdout)
    def test_wizard_no_recovery(self):
        r=self.wizard(["да","да","нет"]);self.assertEqual(r.returncode,2);self.assertIn("RECOVERY_REQUIRED",r.stdout)
    def test_wizard_unsupported(self):
        r=self.wizard(["да","нет"]);self.assertEqual(r.returncode,2);self.assertIn("UNSUPPORTED_SERVER",r.stdout)
    def test_wizard_no_inventory(self):
        r=self.wizard(["да","да","да","8.8.8.8","51820","нет"]);self.assertEqual(r.returncode,2);self.assertIn("NETWORK_INVENTORY_REQUIRED",r.stdout)
    def test_wizard_cancel(self):
        r=self.wizard([":quit"]);self.assertEqual(r.returncode,2);self.assertIn("CANCELLED",r.stdout)
    def test_wizard_bad_ip_reprompt(self):
        a=self.good();a.insert(3,"192.168.0.1");r=self.wizard(a)
        self.assertEqual(r.returncode,0);self.assertNotIn("192.168.0.1",r.stdout+r.stderr)
    def test_wizard_conflicting_net_reprompt(self):
        a=self.good();a.insert(7,"192.168.0.0/24");r=self.wizard(a)
        self.assertEqual(r.returncode,0);self.assertIn("Значение не подходит",r.stderr)
    def test_wizard_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"existing";path.write_text("existing")
            r=self.wizard(self.good(),path);self.assertEqual(r.returncode,2)
            self.assertEqual(path.read_text(),"existing")
    def test_wizard_no_secret_echo(self):
        a=self.good();a.insert(11,"DO_NOT_PRINT_SECRET")
        r=self.wizard(a);self.assertEqual(r.returncode,0);self.assertNotIn("DO_NOT_PRINT_SECRET",r.stdout+r.stderr)
class Firewall(unittest.TestCase):
    def setUp(self):self.d=operator();self.b4=fixture("ufw-before");self.b6=fixture("ufw6-before")
    def gen(self,wan="ens3"):return generate(self.d,wan,self.b4,self.b6)
    def test_nat_scoped(self):
        s=self.gen()["before.rules"];self.assertIn("-s 10.72.19.0/24 -o ens3 -j MASQUERADE",s)
        self.assertEqual(s.count("MASQUERADE"),1);self.assertEqual(s.count("*nat"),1)
    def test_forward_order(self):
        s=self.gen()["before.rules"]
        deny=s.index("-i wg0 -d 169.254.0.0/16 -j DROP")
        allow=s.index("-i wg0 -o ens3 -s 10.72.19.0/24 -j ACCEPT")
        prior=s.index("-m conntrack --ctstate ESTABLISHED -j ACCEPT")
        self.assertLess(deny,allow);self.assertLess(allow,prior)
    def test_ipv6_no_egress(self):
        s=self.gen()["before6.rules"]
        self.assertIn("-i wg0 -j DROP",s);self.assertIn("-o wg0 -j DROP",s)
        self.assertNotIn("MASQUERADE",s);self.assertNotIn("--dport",s)
    def test_udp_only(self):
        s=self.gen()["before.rules"]
        self.assertIn("-i ens3 -p udp --dport 51820 -j ACCEPT",s)
        self.assertNotIn("-p tcp",s)
    def test_host_and_peer_isolation(self):
        s=self.gen()["before.rules"]
        self.assertIn("-A ufw-before-input -i wg0 -j DROP",s)
        self.assertIn("-i wg0 -j DROP",s);self.assertIn("-o wg0 -j DROP",s)
        self.assertIn("-m conntrack --ctstate ESTABLISHED,RELATED",s)
    def test_internal_networks(self):
        self.d["existing_networks"].append("8.8.4.0/24")
        s=self.gen()["before.rules"];self.assertIn("-d 8.8.4.0/24 -j DROP",s)
    def test_reject_shell_injection(self):
        with self.assertRaises(Invalid):self.gen("ens3;id")
    def test_reject_insert_override(self):
        self.b4=self.b4.replace("-A ufw-before-input -i lo","-I ufw-before-input -i lo")
        with self.assertRaises(Invalid):self.gen()
    def test_reject_existing_nat(self):
        self.b4="*nat\nCOMMIT\n"+self.b4
        with self.assertRaises(Invalid):self.gen()
    def test_reject_existing_marker(self):
        self.b4="# BEGIN MATRESHKA VPN\n"+self.b4
        with self.assertRaises(Invalid):self.gen()
    def test_reject_missing_chain(self):
        self.b4=self.b4.replace(":ufw-before-forward - [0:0]\n","")
        with self.assertRaises(Invalid):self.gen()
    def test_cli_candidates_no_source_change(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);a=root/"a";b=root/"b";j=root/"plan.json";out=root/"stage"
            a.write_text(self.b4);b.write_text(self.b6);j.write_text(json.dumps(self.d))
            argv=[sys.executable,str(ROOT/"scripts/ufw_candidate.py"),"--config",str(j),"--before4",str(a),"--before6",str(b),"--wan","ens3","--output",str(out)]
            r=subprocess.run(argv,capture_output=True,text=True);self.assertEqual(r.returncode,0,r.stdout+r.stderr)
            self.assertEqual(a.read_text(),self.b4);self.assertEqual(b.read_text(),self.b6)
            self.assertTrue((out/"manifest.json").is_file())
            self.assertEqual(subprocess.run(argv,capture_output=True).returncode,2)
class ServerConfig(unittest.TestCase):
    def test_actual_config_match(self):
        d=operator();secret=d["devices"][0]["public_key"]
        cfg=make_config(d,secret,lambda _:d["server_public_key"])
        self.assertIn("PrivateKey = "+secret,cfg);self.assertNotIn("PRIVATE_KEY_REQUIRED",cfg)
    def test_secret_injection_rejected(self):
        d=operator()
        with self.assertRaises(Invalid):make_config(d,"bad\nPostUp = id",lambda _:d["server_public_key"])
    def test_reject_synthetic(self):
        with self.assertRaises(Invalid):make_config(BASE,"x",lambda _:BASE["server_public_key"])
    def test_reject_mismatch(self):
        d=operator()
        with self.assertRaises(Invalid):make_config(d,"x",lambda _:d["devices"][0]["public_key"])
    @unittest.skipIf(sys.platform=="win32","POSIX secret permissions")
    def test_private_permissions(self):
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/"key";value=BASE["server_public_key"];f.write_text(value+"\n")
            f.chmod(0o644)
            with self.assertRaises(Invalid):read_private(f)
            f.chmod(0o600);self.assertEqual(read_private(f),value)
    @unittest.skipIf(sys.platform=="win32","POSIX symlink")
    def test_private_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            a=Path(t)/"key";a.write_text(BASE["server_public_key"]);a.chmod(0o600)
            b=Path(t)/"link";b.symlink_to(a)
            with self.assertRaises(OSError):read_private(b)
class ServerPreflight(unittest.TestCase):
    def setUp(self):
        self.good={"os_id":"ubuntu","version":"24.04","root":True,"ufw_active":True,"ufw_deny_in":True,
                   "ufw_deny_route":True,"ufw_ipv6":True,"wan":"ens3"}
    def test_no_authorization_even_if_ready(self):
        r=evaluate(self.good);self.assertEqual(r["status"],"READY_FOR_REVIEW")
        self.assertFalse(r["deployment_authorized"])
    def test_existing_vpn(self):
        self.good["wg_conf"]=True;self.assertIn("EXISTING_WIREGUARD",evaluate(self.good)["blockers"])
    def test_firewall_disabled(self):
        self.good["ufw_active"]=False;self.assertIn("ACTIVE_UFW_DUAL_STACK_DENY_REQUIRED",evaluate(self.good)["blockers"])
    def test_firewall_custom(self):
        self.good["nat_or_custom"]=True;self.assertIn("EXISTING_NAT_OR_CUSTOM_TABLE",evaluate(self.good)["blockers"])
    def test_missing_wan(self):
        self.good["wan"]=None;self.assertIn("ONE_WAN_REQUIRED",evaluate(self.good)["blockers"])
    def test_other_stack(self):
        self.good["other_firewall_or_virtualization"]=True;self.assertIn("EXISTING_NETWORK_STACK",evaluate(self.good)["blockers"])
    def test_failed_probe(self):
        self.good["probe_error"]=True;self.assertIn("READ_ONLY_PROBE_FAILED",evaluate(self.good)["blockers"])
if __name__=="__main__":unittest.main()
