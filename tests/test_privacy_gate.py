import copy,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from privacy_gate import review,STATES,CHANNELS,REMOTE_STATES
from vpn_plan import Invalid
from launch_gate import gate,check_ipv4

def matrix(states,channels):return {s:{c:"PASS" for c in channels} for s in states}
def all_record():
    return dict(mode="ALL",ai_location="local",browser_route="ALL",evidence_scope="owner_device_live",
        owner_confirmed=True,local_ai_closed=True,system_guard="PASS",browser_guard="PASS",inventory="PASS",
        ai_checks=matrix(STATES,CHANNELS),browser_checks=matrix(STATES,CHANNELS),remote_checks={})

class StrictPrivacy(unittest.TestCase):
    def test_complete_evidence_no_auto_authority(self):
        r=review(all_record());self.assertEqual(r["status"],"MANUAL_REVIEW_ONLY")
        for k in ("actual_privacy_proven","launch_authorized","launch_executed","network_executed","firewall_mutation"):
            self.assertFalse(r[k])
    def test_each_channel_in_each_state_blocks(self):
        for runtime in ("ai_checks","browser_checks"):
            for phase in STATES:
                for channel in CHANNELS:
                    with self.subTest(runtime=runtime,phase=phase,channel=channel):
                        d=all_record();d[runtime][phase][channel]="FAIL"
                        r=review(d);self.assertEqual(r["status"],"BLOCKED");self.assertFalse(r["launch_authorized"])
    def test_not_run_unknown_and_limited_block(self):
        for status in ("NOT_RUN","UNKNOWN","LIMITED"):
            d=all_record();d["ai_checks"]["unexpected_drop"]["udp"]=status
            self.assertEqual(review(d)["status"],"BLOCKED")
    def test_missing_state_rejected(self):
        d=all_record();del d["browser_checks"]["initial_disconnected"]
        with self.assertRaises(Invalid):review(d)
    def test_literal_synthetic_pass_not_enough(self):
        d=all_record();d["evidence_scope"]="synthetic"
        self.assertIn("LIVE_DEVICE_EVIDENCE_REQUIRED",review(d)["blockers"])
    def test_system_guard_missing(self):
        d=all_record();d["system_guard"]="NOT_RUN"
        self.assertIn("SYSTEM_KILL_SWITCH_UNVERIFIED",review(d)["blockers"])
    def test_live_ai_closed_first(self):
        d=all_record();d["local_ai_closed"]=False
        self.assertIn("CLOSE_LOCAL_AI_BEFORE_REVIEW",review(d)["blockers"])
    def test_app_cannot_authorize_local_ai(self):
        d=all_record();d.update(mode="APP",browser_route="APP")
        self.assertIn("LOCAL_AI_REQUIRES_ALL_KILL_SWITCH",review(d)["blockers"])
    def remote(self):
        d=all_record();d.update(mode="REMOTE",ai_location="remote",browser_route="APP",system_guard="NOT_RUN",ai_checks={},remote_checks=matrix(REMOTE_STATES,("route",)))
        return d
    def test_remote_requires_local_browser_guard(self):
        d=self.remote();d["browser_guard"]="NOT_RUN"
        self.assertIn("BROWSER_PROCESS_GUARD_UNVERIFIED",review(d)["blockers"])
    def test_remote_local_fallback_rejected(self):
        d=self.remote();d["remote_checks"]["no_local_fallback"]["route"]="FAIL"
        self.assertEqual(review(d)["status"],"BLOCKED")
    def test_remote_browser_not_assumed(self):
        d=self.remote();d["browser_checks"]["connected"]["ipv4"]="UNKNOWN"
        self.assertEqual(review(d)["status"],"BLOCKED")
    def test_remote_with_browser_review_only(self):
        r=review(self.remote());self.assertEqual(r["status"],"MANUAL_REVIEW_ONLY");self.assertFalse(r["launch_authorized"])
    def test_remote_no_local_browser(self):
        d=self.remote();d.update(browser_route="NONE",browser_checks={})
        r=review(d);self.assertEqual(r["status"],"MANUAL_REVIEW_ONLY");self.assertFalse(r["launch_authorized"])
    def test_owner_confirmation_required(self):
        d=all_record();d["owner_confirmed"]=False
        self.assertEqual(review(d)["status"],"BLOCKED")
    def test_gate_never_even_checks_network_or_launches(self):
        observed=Mock(return_value="8.8.8.8");launch=Mock()
        with self.assertRaises(Invalid):gate("8.8.8.8",["app"],observed,launch)
        observed.assert_not_called();launch.assert_not_called()
    def test_old_shortcut_explicit_allow_still_blocks(self):
        import launch_gate
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"profile.json";p.write_text("{}")
            with patch.object(sys,"argv",["gate","run","--config",str(p),"--allow-network-check"]),patch.object(launch_gate,"load_config",return_value=("8.8.8.8",["never"])),patch.object(launch_gate,"check_ipv4") as external,patch.object(launch_gate.subprocess,"Popen") as launcher,patch("builtins.input",return_value="ПРОВЕРЕНО") as consent:
                self.assertEqual(launch_gate.main(),2)
                external.assert_not_called();launcher.assert_not_called();consent.assert_not_called()
    def test_legacy_external_ip_disabled(self):
        with self.assertRaises(Invalid):check_ipv4()
    def test_cli_blocked_and_manual_review_never_launch(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"evidence.json"
            for label,expected in (("synthetic","BLOCKED"),("owner_device_live","MANUAL_REVIEW_ONLY")):
                d=all_record();d["evidence_scope"]=label;p.write_text(json.dumps(d))
                r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/privacy_gate.py"),"--evidence",str(p)],capture_output=True,text=True)
                out=json.loads(r.stdout);self.assertEqual(out["status"],expected);self.assertFalse(out["launch_executed"]);self.assertFalse(out["network_executed"])
if __name__=="__main__":unittest.main()
