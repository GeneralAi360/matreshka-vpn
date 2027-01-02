import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import device_check as device
from privacy_gate import review
from route_profile import prepare
from vpn_plan import Invalid

CONFIG = {"expected": "8.8.8.8", "api.ipify.org": "1.1.1.1", "checkip.amazonaws.com": "9.9.9.9"}


class Device(unittest.TestCase):
    def test_no_consent_or_bad_target(self):
        with patch.object(device, "observe") as send, patch.object(device, "guard") as guard:
            for config, consent in [(CONFIG, False), (CONFIG, 1), ({}, True),
                                    (dict(CONFIG, expected="::1"), True),
                                    (dict(CONFIG, password="xyz"), True),
                                    (dict(CONFIG, expected="1.1.1.1"), True)]:
                with self.assertRaises(Invalid):
                    device.verify(config, consent)
            send.assert_not_called()
            guard.assert_not_called()

    def test_guard_loss(self):
        for steps, count in [([Invalid()], 0), ([(1,"a"), (1,"b")], 0),
                             ([(1,"a")]*2 + [(2,"a")], 1),
                             ([(1,"a")]*3 + [Invalid()], 1)]:
            with patch.object(device, "guard", side_effect=steps), patch.object(
                    device, "observe", return_value=CONFIG["expected"]) as send:
                with self.assertRaises(Invalid):
                    device.verify(CONFIG, True)
                self.assertEqual(send.call_count, count)

    def test_consensus(self):
        with patch.object(device, "guard", return_value=(4,"peer")), patch.object(
                device, "observe", return_value=CONFIG["expected"]) as send:
            device.verify(CONFIG, True)
            self.assertEqual([call.args[0] for call in send.call_args_list], list(device.SOURCES))
            for bad in ("9.9.9.9", "garbage", TimeoutError()):
                send.side_effect = [CONFIG["expected"], bad]
                with self.assertRaises((Invalid, TimeoutError)):
                    device.verify(CONFIG, True)

    def test_namespace_snapshot(self):
        links = [dict(ifname="lo",flags=["LOOPBACK"]),
                 dict(ifname="wg0",flags=["UP"],ifindex=3,linkinfo=dict(info_kind="wireguard"))]
        route = '[{"dev":"wg0"}]'
        with patch.object(device.sys, "platform", "linux"), patch.object(
                device.os.path, "samefile", return_value=False), patch.object(
                device.time, "time", return_value=1000), patch.object(device, "command") as cmd:
            cmd.side_effect = [json.dumps(links),route,route,"peer 999"]
            self.assertEqual(device.guard(), (3,"peer"))
            for data in [[json.dumps(links + [dict(ifname="eth0")])],
                         [json.dumps(links), "[]"], [json.dumps(links), route, route, "peer 0"],
                         [json.dumps(links), route, route, "peer 800"]]:
                cmd.side_effect = data
                with self.assertRaises(Invalid):
                    device.guard()

    def test_initial_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp).resolve()
            for mode, app in [("APP","firefox"), ("APP","chrome"), ("ALL","wireguard"),
                              ("REMOTE","vscode")]:
                report = prepare(parent, mode, app)
                self.assertNotIn(str(parent), json.dumps(report))
                self.assertFalse(report["launch_authorized"])
                folder = parent / f"matreshka-{app}.local"
                evidence = json.loads((folder / "checks.json").read_text())
                self.assertEqual(review(evidence)["readiness"], "BLOCKED")
                plan = json.loads((folder / "plan.json").read_text())
                self.assertFalse(plan["autostart"])
                if app == "firefox":
                    prefs = (folder / "user.js").read_text()
                    self.assertIn("socks_remote_dns", prefs)
                    self.assertIn("127.0.0.1", prefs)
                if mode == "ALL":
                    evidence.update(ai_location="none", ai_checks={})
                    self.assertIn("NO_RUNTIME", review(evidence)["blockers"])
                with self.assertRaises(FileExistsError):
                    prepare(parent, mode, app)
            with self.assertRaises(Invalid):
                prepare(parent, "APP", "../invalid")
