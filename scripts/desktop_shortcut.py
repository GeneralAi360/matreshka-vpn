#!/usr/bin/env python3
"""Create a new local .cmd/.command for the full-device launch gate. Never execute it."""
import argparse
import os
import platform
import shlex
import sys
from pathlib import Path
from vpn_plan import Invalid, require
from launch_gate import load_config

def render(system,python,gate,config):
    values=[str(p) for p in (python,gate,config)]
    require(all(v and not any(c in v for c in ("\r","\n","\x00")) for v in values),"Invalid path")
    if system=="Windows":
        # cmd.exe expansion is dangerous even within quotes; reject special and non-ASCII paths.
        require(all(v.isascii() and not any(c in v for c in ('"','%','!','&','|','<','>','^','(',')')) for v in values),
                "Use native GUI shortcut for special characters or non-ASCII paths")
        cmd=" ".join('"'+v+'"' for v in values[:2])+' run --config "'+values[2]+'" --allow-network-check'
        return "@echo off\r\n"+cmd+"\r\nif errorlevel 1 pause\r\n"
    if system=="Darwin":
        cmd=" ".join(shlex.quote(v) for v in values[:2])+" run --config "+shlex.quote(values[2])+" --allow-network-check"
        return "#!/bin/sh\nexec "+cmd+"\n"
    raise Invalid("Unsupported shortcut OS")

def main():
    p=argparse.ArgumentParser(description="Create but never execute a local shortcut")
    p.add_argument("--config",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        system=platform.system()
        load_config(a.config)
        require(not a.output.parent.is_symlink() and not any(part.lower() in {'startup','launchagents','autostart'} for part in a.output.resolve().parts),
                'Do not install in an automatic startup directory')
        require((system=="Windows" and a.output.suffix.lower()==".cmd") or
                (system=="Darwin" and a.output.suffix.lower()==".command"),"Unexpected launcher suffix")
        text=render(system,Path(sys.executable).resolve(),Path(__file__).with_name("launch_gate.py").resolve(),a.config.resolve())
        # Exclusive creation in user's chosen directory; not an autorun location. No execution.
        flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)
        fd=os.open(a.output,flags,0o700 if system=="Darwin" else 0o600)
        with os.fdopen(fd,"w",encoding="utf-8",newline="") as f:f.write(text)
        print("SHORTCUT_CREATED_NOT_EXECUTED")
        return 0
    except (Invalid,OSError,ValueError,TypeError,UnicodeError,RecursionError):
        print("BLOCKED: use native shortcut guide or choose a new file/path; existing files unchanged")
        return 2

if __name__=="__main__":
    sys.exit(main())
