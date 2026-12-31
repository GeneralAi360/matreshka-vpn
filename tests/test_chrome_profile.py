import json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from chrome_profile import make_plan, flags
from vpn_modes import app_support
from vpn_plan import Invalid
class ChromeProfile(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
        self.exe=self.root/"chrome.exe";self.exe.touch()
    def tearDown(self):self.tmp.cleanup()
    def test_desktop_support(self):
        for os in ("windows","macos","linux"):
            self.assertIn("CHROME_PROFILE_LIVE_UNVERIFIED",app_support("Chrome",os))
        for os in ("ios","android"):
            self.assertFalse(app_support("Chrome",os).startswith("SOCKS5_SETTINGS_DOCUMENTED"))
    def test_plan_no_write(self):
        p=make_plan(self.exe,self.root,1080);self.assertFalse(Path(p["profile"]).exists());self.assertFalse(p["launch_executed"])
    def test_prepare_unique(self):
        a=make_plan(self.exe,self.root,1080,True);b=make_plan(self.exe,self.root,1080,True)
        self.assertNotEqual(a["profile"],b["profile"]);self.assertEqual(list(Path(a["profile"]).iterdir()),[])
    def test_exact_proxy_flags_and_no_debug(self):
        a=flags(self.root/"test",1080);self.assertIn("--proxy-server=socks5://127.0.0.1:1080",a)
        self.assertIn("--proxy-bypass-list=<-loopback>",a);self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",a)
        for forbidden in ("direct://","remote-debugging","no-sandbox","ignore-certificate"):
            self.assertNotIn(forbidden," ".join(a))
    def test_invalid_port(self):
        for port in (0,65536,True,"1080"):
            with self.assertRaises(Invalid):make_plan(self.exe,self.root,port,True)
    def test_invalid_exe(self):
        with self.assertRaises(Invalid):make_plan(self.root/"other.exe",self.root,1080)
    def test_consent_gate(self):
        r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/chrome_profile.py"),"prepare","--chrome",str(self.exe),"--parent",str(self.root)],capture_output=True,text=True)
        self.assertEqual(r.returncode,2);self.assertEqual(list(self.root.iterdir()),[self.exe])
    def test_real_cli_plan(self):
        r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/chrome_profile.py"),"plan","--chrome",str(self.exe),"--parent",str(self.root)],capture_output=True,text=True)
        self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)["status"],"CHROME_PLAN_ONLY")
    def test_chrome_wizard(self):
        r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/vpn_modes.py")],input="L\nmacos\nChrome\nB\n",capture_output=True,text=True)
        self.assertEqual(r.returncode,0);self.assertIn("CHROME_PROFILE_LIVE_UNVERIFIED",r.stdout)
