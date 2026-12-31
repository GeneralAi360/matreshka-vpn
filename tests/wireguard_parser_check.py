"""Only local ephemeral test keys/config; no network or interface mutation."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from server_config import derive, make_config
from vpn_plan import plan
d=json.loads((ROOT/"examples/lab.json").read_text())
d["environment"]="operator";d["endpoint"]="8.8.8.8";d["dns_ipv4"]=["1.1.1.1"]
server=subprocess.check_output(["wg","genkey"],text=True).strip()
d["server_public_key"]=derive(server)
keys=[]
for device in d["devices"]:
    secret=subprocess.check_output(["wg","genkey"],text=True).strip()
    device["public_key"]=derive(secret);keys.append(secret)
with tempfile.TemporaryDirectory() as t:
    f=Path(t)/"wg0.conf";f.touch(mode=0o600)
    f.write_text(make_config(d,server,derive))
    # Output includes private keys: capture in memory, never print.
    stripped=subprocess.check_output(["wg-quick","strip",str(f)],text=True)
    assert "[Interface]" in stripped and "ListenPort" in stripped and "PRIVATE_KEY_REQUIRED" not in stripped
    for idx,c in enumerate(plan(d)["clients"]):
        cf=Path(t)/f"wg{idx+1}.conf";cf.touch(mode=0o600)
        cf.write_text(c["template"].replace("PRIVATE_KEY_REQUIRED",keys[idx]))
        parsed=subprocess.check_output(["wg-quick","strip",str(cf)],text=True)
        assert "AllowedIPs = 0.0.0.0/0, ::/0" in parsed and "PRIVATE_KEY_REQUIRED" not in parsed
print("WIREGUARD LOCAL KEY + WG-QUICK STRIP: PASS; kernel/live tunnel NOT_RUN")
