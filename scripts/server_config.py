#!/usr/bin/env python3
"""Materialize the already reviewed plan on the server, never printing a private key."""
import argparse
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from vpn_plan import Invalid, key, plan, require, no_duplicates

def read_private(path):
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)
    fd=os.open(path,flags)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                and not st.st_mode & 0o077 and st.st_nlink==1,"Secret file is not private")
        with os.fdopen(fd,"rb",closefd=False) as f:
            raw=f.read(129)
        require(len(raw)<=128,"Invalid key size")
        return key(raw.decode("ascii").strip())
    finally:
        os.close(fd)

def make_config(data,secret,derive):
    require(data["environment"]=="operator","Synthetic plan is not deployable")
    p=plan(data)
    key(secret)
    require(key(derive(secret))==data["server_public_key"],"Public key mismatch")
    return p["server_template"].replace("PRIVATE_KEY_REQUIRED",secret,1)

def derive(secret):
    result=subprocess.run(["wg","pubkey"],input=secret+"\n",text=True,
                          capture_output=True,check=True,timeout=10)
    return result.stdout.strip()

def main():
    p=argparse.ArgumentParser(description="Materialize server config in a new private file only")
    p.add_argument("--config",type=Path,required=True)
    p.add_argument("--key-file",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--confirm",choices=["STAGE-CONFIG"],required=True)
    a=p.parse_args()
    try:
        require(os.name=="posix" and os.geteuid()==0,"Run only as root on approved Linux server")
        require(a.output.parent.resolve()!=Path("/etc/wireguard") and a.output.resolve()!=Path("/etc/wireguard/wg0.conf"),"Stage only; do not target live config")
        require(a.config.stat().st_size<=65536,"Config too large")
        data=json.loads(a.config.read_text(),object_pairs_hook=no_duplicates)
        payload=make_config(data,read_private(a.key_file),derive)
        # Require a root-only staging directory, no symlink or replacement of files.
        require(not a.output.parent.is_symlink(),"Staging directory cannot be symlink")
        st=a.output.parent.stat()
        require(st.st_uid==0 and not st.st_mode & 0o077,"Staging directory must be root-only")
        flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)
        fd=os.open(a.output,flags,0o600)
        with os.fdopen(fd,"w",encoding="ascii") as out:
            out.write(payload)
        print(json.dumps({"status":"CONFIG_STAGED","deployment_authorized":False,"live_checks":"NOT_RUN"}))
        return 0
    except (Invalid,OSError,ValueError,KeyError,TypeError,UnicodeError,RecursionError,subprocess.SubprocessError):
        print(json.dumps({"status":"BLOCKED","deployment_authorized":False,"live_checks":"NOT_RUN"}))
        return 2

if __name__=="__main__":
    sys.exit(main())
