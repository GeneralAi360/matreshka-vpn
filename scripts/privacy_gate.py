#!/usr/bin/env python3
"""Deny-by-default strict privacy review. No networking, process launch or firewall edits."""
import argparse
import json
import sys
from pathlib import Path
from vpn_plan import Invalid, require, no_duplicates

STATES=("connected","unexpected_drop","initial_disconnected","manual_off","reboot_before_tunnel","sleep_wake","reconnect","network_change")
CHANNELS=("ipv4","ipv6","dns","udp","webrtc","child_processes")
REMOTE_STATES=("verified_vps_egress","ssh_drop","reconnect","restart","no_local_fallback","remote_dns_ipv6_udp","remote_children")
FIELDS={"mode","ai_location","browser_route","evidence_scope","owner_confirmed","local_ai_closed","system_guard","browser_guard","inventory","ai_checks","browser_checks","remote_checks"}
STATUSES={"PASS","FAIL","NOT_RUN","UNKNOWN","LIMITED"}

def matrix(value, states, channels, prefix, blockers):
    require(type(value) is dict,"Expected matrix")
    require(set(value)==set(states),"Missing or extra states")
    for state in states:
        row=value[state]
        require(type(row) is dict and set(row)==set(channels),"Missing or extra channels")
        for channel in channels:
            status=row[channel]
            require(type(status) is str and status in STATUSES,"Invalid status")
            if status!="PASS":blockers.append(f"{prefix}:{state}:{channel}")

def review(d):
    require(type(d) is dict and set(d)==FIELDS,"Invalid evidence schema")
    require(d["mode"] in {"ALL","APP","REMOTE"},"Invalid mode")
    require(d["ai_location"] in {"local","remote","none"},"Invalid AI runtime")
    require(d["browser_route"] in {"ALL","APP","NONE"},"Invalid browser route")
    require(type(d["owner_confirmed"]) is bool and type(d["local_ai_closed"]) is bool,"Invalid flags")
    for k in ("system_guard","browser_guard","inventory"):
        require(type(d[k]) is str and d[k] in STATUSES,"Invalid guard")
    require(d["evidence_scope"] in {"owner_device_live","synthetic","unknown"},"Invalid evidence scope")
    b=[]
    if d["evidence_scope"]!="owner_device_live":b.append("LIVE_DEVICE_EVIDENCE_REQUIRED")
    if not d["owner_confirmed"]:b.append("OWNER_REVIEW_REQUIRED")
    if not d["local_ai_closed"]:b.append("CLOSE_LOCAL_AI_BEFORE_REVIEW")
    if d["inventory"]!="PASS":b.append("RUNTIME_INVENTORY_UNVERIFIED")
    mode,ai,browser=d["mode"],d["ai_location"],d["browser_route"]
    if ai=="local" and mode!="ALL":b.append("LOCAL_AI_REQUIRES_ALL_KILL_SWITCH")
    if mode=="REMOTE" and ai!="remote":b.append("REMOTE_RUNTIME_REQUIRED")
    if ai=="remote" and mode!="REMOTE":b.append("REMOTE_MODE_REQUIRED")
    if mode=="ALL" and browser not in {"ALL","NONE"}:b.append("ALL_BROWSER_ROUTE_REQUIRED")
    if mode=="APP" and browser!="APP":b.append("APP_BROWSER_ROUTE_REQUIRED")
    if mode=="ALL" and ai=="none" and browser=="NONE":b.append("NO_RUNTIME")
    if mode=="ALL" or browser=="ALL":
        if d["system_guard"]!="PASS":b.append("SYSTEM_KILL_SWITCH_UNVERIFIED")
    if browser=="APP" and d["browser_guard"]!="PASS":b.append("BROWSER_PROCESS_GUARD_UNVERIFIED")
    if ai=="local":matrix(d["ai_checks"],STATES,CHANNELS,"AI",b)
    else:require(d["ai_checks"]=={},"Unexpected local AI matrix")
    if browser!="NONE":matrix(d["browser_checks"],STATES,CHANNELS,"BROWSER_LOGIN",b)
    else:require(d["browser_checks"]=={},"Unexpected browser matrix")
    if ai=="remote":matrix(d["remote_checks"],REMOTE_STATES,("route",),"REMOTE",b)
    else:require(d["remote_checks"]=={},"Unexpected remote matrix")
    # Supplied evidence is unauthenticated. Even all PASS is a manual-review candidate,
    # not an enforcement mechanism, not a permission and not launch authorization.
    return {"schema":"matreshka.readiness.v1","mode":mode,"readiness":"BLOCKED" if b else "MANUAL_REVIEW_ONLY",
            "status":"BLOCKED" if b else "MANUAL_REVIEW_ONLY",
            "blockers":b,"actual_privacy_proven":False,"launch_authorized":False,
            "launch_executed":False,"network_executed":False,"firewall_mutation":False,
            "note":"Confirm live enforcement on exact device/runtime; no automatic launch."}

def main():
    p=argparse.ArgumentParser(description="Offline strict privacy review; no launch")
    p.add_argument("--evidence",required=True,type=Path)
    a=p.parse_args()
    try:
        raw=a.evidence.read_bytes();require(len(raw)<=65536,"Evidence too large")
        d=json.loads(raw,object_pairs_hook=no_duplicates)
        out=review(d);print(json.dumps(out,indent=2));return 0 if out["status"]=="MANUAL_REVIEW_ONLY" else 2
    except (Invalid,ValueError,TypeError,KeyError,OSError,RecursionError):
        print(json.dumps({"status":"BLOCKED","actual_privacy_proven":False,"launch_authorized":False,"launch_executed":False,"network_executed":False,"firewall_mutation":False}));return 2
if __name__=="__main__":sys.exit(main())
