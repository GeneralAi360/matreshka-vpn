#!/usr/bin/env python3
"""Offline compare-only device and recovery plans. Never apply, read secrets, or write files."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from vpn_plan import Invalid, parse, require
from vpn_doctor import read_config

def digest(d):
    return hashlib.sha256(json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()

def compare(old,new):
    parse(old);parse(new)
    require(old["environment"]==new["environment"],"Profile mismatch")
    require({k:v for k,v in old.items() if k!="devices"}=={k:v for k,v in new.items() if k!="devices"},"Non-peer settings changed")
    a={d["name"]:d for d in old["devices"]};b={d["name"]:d for d in new["devices"]}
    removed=set(a)-set(b);added=set(b)-set(a);common=set(a)&set(b)
    changes=[]
    for n in sorted(removed): changes.append({"operation":"REVOKE","slot":a[n]["slot"]})
    for n in sorted(added):
        require(not any(d["slot"]==b[n]["slot"] or d["public_key"]==b[n]["public_key"] for d in a.values()),"Do not reuse unrevoked slot/key")
        changes.append({"operation":"ADD","slot":b[n]["slot"]})
    for n in sorted(common):
        if a[n]==b[n]:continue
        require(a[n]["slot"]==b[n]["slot"] and a[n]["os"]==b[n]["os"] and a[n]["public_key"]!=b[n]["public_key"],"Only key rotation allowed for existing device")
        require(not any(d["public_key"]==b[n]["public_key"] for d in a.values()),"Do not reuse key")
        changes.append({"operation":"ROTATE","slot":b[n]["slot"]})
    require(len(changes)==1,"Exactly one peer change per plan")
    return {"status":"PEER_PLAN_ONLY","change":changes[0],"before_registry_sha256":digest(old),"candidate_registry_sha256":digest(new),
            "deployment_authorized":False,"required_confirmation":"APPROVE-PEER-"+changes[0]["operation"],
            "steps":["Verify live peers and persistent config match old registry in private local session; ensure recovery SSH.",
                     "Stage exact one-peer diff in root-only location; no public/private keys in output or chat.",
                     "For rotation revoke old key first, then add new key; do not accept two keys sharing AllowedIPs. For revoke remove runtime AND persistent peer. Never restore compromised key.",
                     "After separate explicit approval, operator applies manually; verify new peer handshake or revoked peer failure, unaffected peers and persistence."]}

def restore(expected,observed):
    parse(expected);parse(observed)
    require(expected==observed,"Restore registry differs")
    return {"status":"PUBLIC_REGISTRY_MATCH_ONLY","registry_sha256":digest(expected),"deployment_authorized":False,"secret_backup_integrity":"NOT_RUN",
            "steps":["Owner verifies encrypted offline backup and independent trusted checksum locally; never upload private keys or QR.",
                     "Confirm SSH console, current server identity, WAN, route overlap, exact expected peer inventory and revoked peers absent.",
                     "Extract only into protected staging, never overwrite live /etc. Inspect archive paths and symlinks; verify server key-derived public key locally.",
                     "Do not restore retired/compromised keys or rollback revocations; rotate instead.",
                     "Review current firewall diff and explicit staged rollback; separately approve any live restoration.",
                     "Run full acceptance after restore, keep recovery access."]}
def main():
    p=argparse.ArgumentParser(description="Read-only peer and public registry restore planning")
    p.add_argument("operation",choices=["change","restore-check"]);p.add_argument("--before",required=True,type=Path);p.add_argument("--candidate",required=True,type=Path)
    a=p.parse_args()
    try:
        old=read_config(a.before);new=read_config(a.candidate)
        result=compare(old,new) if a.operation=="change" else restore(old,new)
        print(json.dumps(result,indent=2));return 0
    except (Invalid,ValueError,TypeError,KeyError,OSError,RecursionError):
        print(json.dumps({"status":"BLOCKED","deployment_authorized":False,"message":"Validate exact public inventories, one change, no key/slot reuse, and matching restore registry."}));return 2
if __name__=="__main__":sys.exit(main())
