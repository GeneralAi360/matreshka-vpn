import json, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from vpn_plan import Invalid
from ssh_access import build
from launch_gate import load_config, gate
from desktop_shortcut import render
from vpn_modes import app_support

class Modes(unittest.TestCase):
    def call(self,answers):
        return subprocess.run([sys.executable,str(ROOT/"scripts/vpn_modes.py")],
                              input="\n".join(answers)+"\n",text=True,capture_output=True,timeout=8)
    def test_remote_no_vpn(self):
        r=self.call(["R","Antigravity Remote SSH"]);self.assertEqual(r.returncode,0)
        self.assertIn("REMOTE_EGRESS_REVIEW",r.stdout);self.assertIn("🖥️",r.stdout)
        self.assertNotIn("WireGuard на сервере установлен",r.stdout)
    def test_firefox(self):
        r=self.call(["L","windows","Firefox","B"]);self.assertEqual(r.returncode,0);self.assertIn("SOCKS5_SETTINGS_DOCUMENTED_LIVE_UNVERIFIED",r.stdout)
        self.assertIn("🎯",r.stdout);self.assertIn("❓",r.stdout)
    def test_codex_blocked(self):
        r=self.call(["L","windows","Codex","B"]);self.assertEqual(r.returncode,2);self.assertIn("APP_WIDE_PROXY_UNVERIFIED",r.stdout)
    def test_antigravity_blocked(self):
        r=self.call(["L","macos","Antigravity","B"]);self.assertEqual(r.returncode,2)
    def test_other_browser_blocked(self):
        r=self.call(["L","windows","Edge","B"]);self.assertEqual(r.returncode,2)
        self.assertEqual(app_support("Firefox","android"),"APP_PROXY_SUPPORT_UNVERIFIED")
    def test_full_handoff(self):
        r=self.call(["L","macos","Safari","A","нет"]);self.assertEqual(r.returncode,2)
        self.assertIn("NEED_VPS_SETUP",r.stdout);self.assertIn("🌐",r.stdout)
    def test_both_handoff(self):
        r=self.call(["C","windows","Codex","C","нет"]);self.assertEqual(r.returncode,2)
        self.assertIn("NEED_VPS_SETUP",r.stdout);self.assertIn("Сначала A",r.stdout)
    def test_invalid(self):
        r=self.call(["X"]);self.assertEqual(r.returncode,2);self.assertIn("STOPPED",r.stdout)

class SSH(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        root=Path(self.temp.name);self.identity=root/"id";self.known=root/"known"
        self.identity.write_text("not-a-real-key");self.known.write_text("pinned-placeholder")
    def tearDown(self):self.temp.cleanup()
    def args(self,op="probe",**kwargs):
        d=dict(ip="8.8.8.8",user="tester",port=22,identity=self.identity,known_hosts=self.known,operation=op)
        d.update(kwargs);return build(**d)
    def test_probe_strict(self):
        a=self.args();self.assertIn("StrictHostKeyChecking=yes",a);self.assertIn("ClearAllForwardings=yes",a)
        self.assertEqual(a[-1],"true");self.assertNotIn("-D",a);self.assertIn("none",a)
        self.assertIn("BatchMode=yes",a);self.assertIn("ProxyCommand=none",a)
    def test_proxy_loopback_only(self):
        a=self.args("proxy",local_port=1081)
        self.assertIn("-N",a);self.assertIn("-T",a);self.assertIn("127.0.0.1:1081",a);self.assertNotIn("-g",a)
        self.assertIn("ExitOnForwardFailure=yes",a);self.assertNotIn("true",a);self.assertEqual(a[-1],"tester@8.8.8.8")
    def test_injection(self):
        for kwargs in ({"user":"root"},{"user":"-bad"},{"ip":"8.8.8.8\nwhoami"},{"ip":"127.0.0.1"},{"port":0},{"local_port":80,"op":"proxy"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(Invalid):self.args(**kwargs)
    def test_empty_known(self):
        self.known.write_text("")
        with self.assertRaises(Invalid):self.args()
    @unittest.skipUnless(shutil.which("ssh"),"OpenSSH binary not available")
    def test_native_ssh_parse_only(self):
        for op in ("probe","proxy"):
            a=self.args(op)
            p=subprocess.run([a[0],"-G",*a[1:]],capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn("stricthostkeychecking true",p.stdout)
            if op=="proxy":self.assertRegex(p.stdout,r"dynamicforward (?:\[127\.0\.0\.1\]|127\.0\.0\.1):1080")
    def test_no_actual_network_on_plan(self):
        import ssh_access
        argv=["ssh_access","plan","--ip","8.8.8.8","--user","tester","--identity",str(self.identity),"--known-hosts",str(self.known)]
        with patch.object(sys,"argv",argv),patch.object(ssh_access.shutil,"which",return_value="ssh"),patch.object(ssh_access.subprocess,"run") as run:
            self.assertEqual(ssh_access.main(),0);run.assert_not_called()
        argv[1]="proxy"
        with patch.object(sys,"argv",argv),patch.object(ssh_access.shutil,"which",return_value="ssh"),patch.object(ssh_access.subprocess,"run") as run:
            self.assertEqual(ssh_access.main(),2);run.assert_not_called()

class Launch(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();r=Path(self.temp.name);self.cfg=r/"launcher.local.json"
        self.app=r/"Neutral.app";(self.app/"Contents").mkdir(parents=True);(self.app/"Contents/Info.plist").write_text("example")
        self.data={"mode":"full-device","app_path":str(self.app),"expected_ipv4":"8.8.8.8"}
    def tearDown(self):self.temp.cleanup()
    def load(self):
        self.cfg.write_text(json.dumps(self.data));return load_config(self.cfg,"Darwin")
    def test_mac_bundle(self):
        expected,argv=self.load();self.assertEqual(expected,"8.8.8.8");self.assertEqual(argv[:2],["/usr/bin/open","-a"])
    def test_b_blocked(self):
        self.data["mode"]="app-only"
        with self.assertRaises(Invalid):self.load()
    def test_demo_ip_rejected(self):
        self.data["expected_ipv4"]="203.0.113.10"
        with self.assertRaises(Invalid):self.load()
    def test_relative_and_missing_blocked(self):
        self.data["app_path"]="relative.app"
        with self.assertRaises(Invalid):self.load()
    def test_unknown_field_rejected(self):
        self.data["password"]="secret"
        with self.assertRaises(Invalid):self.load()
    def test_gate_ipv4_mismatch_no_launch(self):
        launched=[]
        with self.assertRaises(Invalid):gate("8.8.8.8",["test"],lambda:"1.1.1.1",launched.append)
        self.assertEqual(launched,[])
    def test_gate_match_also_blocks(self):
        launched=[]
        with self.assertRaises(Invalid):gate("8.8.8.8",["test"],lambda:"8.8.8.8",launched.append)
        self.assertEqual(launched,[])
    def test_ui_plan_no_network(self):
        import launch_gate
        self.load()
        with patch.object(sys,"argv",["gate","plan","--config",str(self.cfg)]),patch.object(launch_gate.platform,"system",return_value="Darwin"),patch.object(launch_gate,"check_ipv4") as check,patch.object(launch_gate.subprocess,"Popen") as launch:
            self.assertEqual(launch_gate.main(),0);check.assert_not_called();launch.assert_not_called()
    def test_ui_no_permission_no_network(self):
        import launch_gate
        self.load()
        with patch.object(sys,"argv",["gate","run","--config",str(self.cfg)]),patch.object(launch_gate.platform,"system",return_value="Darwin"),patch.object(launch_gate,"check_ipv4") as check,patch.object(launch_gate.subprocess,"Popen") as launch:
            self.assertEqual(launch_gate.main(),2);check.assert_not_called();launch.assert_not_called()

class Shortcut(unittest.TestCase):
    def test_windows_quoting(self):
        s=render("Windows","C:/Program Files/Python/python.exe","C:/app/launch_gate.py","C:/Desktop/launcher.local.json")
        self.assertIn('"C:/Program Files/Python/python.exe"',s);self.assertIn("plan --config",s)
        self.assertNotIn("WireGuard.exe",s);self.assertNotIn("password",s)
    def test_windows_injection(self):
        for p in ["C:/bad%PATH%.exe","C:/x&y.exe",'C:/x"y.exe',"C:/x\n.exe","C:/тест.exe"]:
            with self.subTest(p=p),self.assertRaises(Invalid):render("Windows",p,"gate","cfg")
    def test_mac_quoting(self):
        s=render("Darwin","/space path/python","/path/o'neil/gate.py","/desktop/config.json")
        self.assertIn("#!/bin/sh\nexec ",s);self.assertIn("plan --config",s)
        subprocess.run(["sh","-n"],input=s,text=True,check=True) if shutil.which("sh") else None
    def test_newline_reject(self):
        with self.assertRaises(Invalid):render("Darwin","/bad\npath","gate","cfg")
    def test_never_launch_from_render(self):
        with patch("subprocess.Popen") as popen:
            render("Darwin","/p","/g","/c");popen.assert_not_called()

class SplitPathDocs(unittest.TestCase):
    def test_remote_and_local_browser_acceptance_independent(self):
        doc=(Path(__file__).resolve().parents[1]/"references/app-proxy.md").read_text(encoding="utf-8")
        for expected in ("https://antigravity.google/docs/ssh/", "HTTP/HTTPS-ссылки", "локальную авторизацию OAuth", "`/browser`", "не подключается к Chrome ноутбука", "именно удалённого runtime", "локального браузера по умолчанию", "отдельные PASS/FAIL/BLOCKED/NOT_RUN"):
            self.assertIn(expected,doc)
    def test_browser_only_failure_and_direct_control_are_distinct(self):
        doc=(Path(__file__).resolve().parents[1]/"references/app-proxy.md").read_text(encoding="utf-8")
        for expected in ("отдельный тестовый профиль Firefox", "новый, некешированный", "обычный браузер остаётся работоспособным и прямым", "ожидается ошибка соединения", "FAIL/LIMITED", "только к проверенному браузерному веб-трафику", "WebRTC/UDP"):
            self.assertIn(expected,doc)

if __name__=="__main__":unittest.main()
