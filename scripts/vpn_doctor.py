#!/usr/bin/env python3
"""Read-only, redacted WireGuard status and symptom recommendations."""
import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from vpn_plan import Invalid, parse, no_duplicates, require

def read_config(path):
    raw=path.read_bytes()
    require(len(raw)<=65536,"Config too large")
    d=json.loads(raw,object_pairs_hook=no_duplicates)
    parse(d)
    return d

def wg_rows(command):
    # Never request dump/showconf/private-key/preshared-keys/endpoints.
    require(command in ("latest-handshakes","transfer","allowed-ips"),"Invalid probe")
    r=subprocess.run(["wg","show","wg0",command],capture_output=True,text=True,timeout=10)
    require(r.returncode==0,"Read probe failed")
    rows={}
    for line in r.stdout.splitlines():
        parts=line.split("\t")
        require(len(parts)==(3 if command=="transfer" else 2),"Unexpected output")
        require(parts[0] not in rows,"Duplicate row")
        rows[parts[0]]=parts[1:]
    return rows

def collect():
    return {k:wg_rows(k) for k in ("latest-handshakes","transfer","allowed-ips")}

def summarize(d, a, b, now):
    _,n4,n6,_,_,_=parse(d)
    result=[]
    expected={dev["public_key"] for dev in d["devices"]}
    sets=[set(s[k]) for s in (a,b) for k in ("latest-handshakes","transfer","allowed-ips")]
    mismatched=any(s!=expected for s in sets)
    for dev in d["devices"]:
        k=dev["public_key"]
        if any(k not in s for s in sets):
            state="MISSING_OR_CHANGED_PEER"; directions=None
        else:
            allowed=set(b["allowed-ips"][k][0].replace(","," ").split())
            ts=int(b["latest-handshakes"][k][0])
            before=[int(x) for x in a["transfer"][k]]
            after=[int(x) for x in b["transfer"][k]]
            require(len(before)==len(after)==2 and min(before+after)>=0 and 0<=ts<=now+5,"Invalid counters")
            want={f"{n4[dev['slot']]}/32",f"{n6[dev['slot']]}/128"}
            directions={"rx_growth":after[0]>before[0],"tx_growth":after[1]>before[1]}
            if allowed!=want: state="ALLOWED_IPS_MISMATCH"
            elif any(x<y for x,y in zip(after,before)): state="COUNTERS_RESET_RECHECK"
            elif ts==0: state="NO_HANDSHAKE"
            elif now-ts>180: state="STALE_OR_IDLE"
            elif not all(directions.values()): state="TRAFFIC_NOT_PROVEN"
            else: state="HANDSHAKE_AND_COUNTER_GROWTH"
        # Never print key, peer endpoint, raw stdout/stderr, addresses or counters.
        result.append({"device_slot":dev["slot"],"state":state,"directions":directions})
    return {"status":"REVIEW_REQUIRED" if mismatched or any(x["state"]!="HANDSHAKE_AND_COUNTER_GROWTH" for x in result) else "COUNTERS_OBSERVED",
            "registry_mismatch":mismatched,"peers":result,"deployment_authorized":False,
            "internet_dns_mtu_leaks":"NOT_RUN","note":"Keepalives may grow counters; observation alone does not prove user traffic."}

ADVICE={
 "no-handshake":["Check client activation, verified peer public keys, configured UDP port and provider/host firewall.","Do not open extra ports or disable firewall."],
 "no-traffic":["During approved neutral test compare two counter samples; check AllowedIPs, routes, forwarding and scoped NAT.","Counters including keepalives are not Internet proof."],
 "dns":["If an approved IP-based test works but hostname resolution fails, verify configured DNS, routes and browser DoH separately.","Do not replace DNS automatically."],
 "mtu":["If small tests succeed but larger requests hang, compare small vs large approved requests in the same runtime.","Review path MTU; agree a reversible one-client MTU trial; no global change."],
 "egress":["Verify origin in actual process, not merely terminal; compare VPS IPv4 and approved destination response.","Test remote workspace vs local browser and OAuth separately."]
}
def main():
    p=argparse.ArgumentParser(description="Read-only VPN doctor; no network test or mutation")
    p.add_argument("operation",choices=["explain","status"])
    p.add_argument("--symptom",choices=list(ADVICE))
    p.add_argument("--config",type=Path)
    p.add_argument("--confirm")
    args=p.parse_args()
    try:
        if args.operation=="explain":
            require(args.symptom is not None,"Choose symptom")
            out={"status":"SUGGESTIONS_ONLY","steps":ADVICE[args.symptom],"deployment_authorized":False}
        else:
            require(args.confirm=="READ-PEER-STATUS" and args.config is not None,"Explicit consent required")
            require(shutil.which("wg") is not None,"wg unavailable")
            d=read_config(args.config)
            require(d["environment"]=="operator","Operator profile required")
            a=collect();time.sleep(3);b=collect()
            out=summarize(d,a,b,int(time.time()))
        print(json.dumps(out,ensure_ascii=False,indent=2))
        return 0
    except (Invalid,ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,RecursionError):
        print(json.dumps({"status":"BLOCKED","message":"Verify local wg tools/permissions, consent and registry. No raw errors shown.","deployment_authorized":False}))
        return 2
if __name__=="__main__":sys.exit(main())
