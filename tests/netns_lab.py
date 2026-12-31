"""Opt-in root disposable lab: all links, WireGuard and firewall inside a child net/mount namespace."""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from ufw_candidate import generate
from server_config import derive
from vpn_plan import plan

def run(*argv, data=None, ok=True):
    r=subprocess.run(argv,input=data,capture_output=True,text=True,timeout=12)
    if ok and r.returncode: raise RuntimeError("Lab command failed: "+argv[0])
    return r

def ns(name,*argv,data=None,ok=True):return run("ip","netns","exec",name,*argv,data=data,ok=ok)
def ipn(name,*argv):return run("ip","-n",name,*argv)
def check(condition,msg):
    if not condition: raise RuntimeError(msg)

def inner(parent):
    check(os.environ.get("MATRESHKA_ISOLATED_LAB")=="YES","Explicit opt-in missing")
    check(os.readlink(f"/proc/{os.getppid()}/ns/net")==parent,"Parent namespace not verified")
    check(os.readlink("/proc/self/ns/net")!=parent,"Not isolated")
    check(run("ip","-j","link","show").returncode==0,"No namespace")
    check([x["ifname"] for x in json.loads(run("ip","-j","link","show").stdout)]==["lo"],"Unexpected external interfaces")
    for name in ("client","server","wan"):run("ip","netns","add",name);ipn(name,"link","set","lo","up")
    try:
        for a,b,na,nb in (("cl0","lan0","client","server"),("out0","edge0","server","wan")):
            run("ip","link","add",a,"type","veth","peer","name",b)
            run("ip","link","set",a,"netns",na);run("ip","link","set",b,"netns",nb)
            ipn(na,"link","set",a,"up");ipn(nb,"link","set",b,"up")
        ipn("client","addr","add","192.0.2.2/24","dev","cl0")
        ipn("server","addr","add","192.0.2.1/24","dev","lan0")
        ipn("server","addr","add","198.51.100.1/24","dev","out0")
        ipn("wan","addr","add","198.51.100.2/24","dev","edge0")
        ipn("wan","addr","add","8.8.8.8/32","dev","lo") # purely isolated synthetic endpoint
        ipn("server","route","add","8.8.8.8/32","via","198.51.100.2")
        ipn("wan","addr","add","10.22.0.1/32","dev","lo")
        ipn("server","route","add","10.22.0.1/32","via","198.51.100.2")
        d=json.loads((ROOT/"examples/lab.json").read_text())
        d.update(endpoint="192.0.2.1",udp_port=51820,devices=d["devices"][:1],existing_networks=[])
        server=run("wg","genkey").stdout.strip()
        client=run("wg","genkey").stdout.strip()
        d["server_public_key"]=derive(server);d["devices"][0]["public_key"]=derive(client)
        c=plan(d)
        n4=__import__("ipaddress").ip_network(d["tunnel_ipv4"])
        with tempfile.TemporaryDirectory() as t:
            # wg-quick strip accepts paths with wg interface names; no secret printed.
            for name,key,config in (("server",server,c["server_template"].replace("PRIVATE_KEY_REQUIRED",server)),("client",client,c["clients"][0]["template"].replace("PRIVATE_KEY_REQUIRED",client))):
                f=Path(t)/"wg0.conf";f.touch(mode=0o600);f.write_text(config)
                ipn(name,"link","add","wg0","type","wireguard")
                stripped=run("wg-quick","strip",str(f)).stdout
                ns(name,"wg","setconf","wg0","/dev/stdin",data=stripped)
                f.unlink()
                ipn(name,"link","set","wg0","up")
            ipn("server","addr","add",f"{n4[1]}/24","dev","wg0")
            ipn("client","addr","add",f"{n4[d['devices'][0]['slot']]}/24","dev","wg0")
        # Use real generated IPv4/IPv6 candidates, fixture chains only. Provider firewall not represented.
        fixture=lambda prefix: "*filter\n:"+prefix+"-input - [0:0]\n:"+prefix+"-forward - [0:0]\n-A "+prefix+"-input -i lo -j ACCEPT\nCOMMIT\n"
        rules=generate(d,"out0",fixture("ufw-before"),fixture("ufw6-before"))
        # Test transport comes from lan0; explicitly allow only the synthetic handshake on that lab link.
        ns("server","iptables-restore",data=rules["before.rules"])
        ns("server","ip6tables-restore",data=rules["before6.rules"])
        for cmd,prefix in (("iptables","ufw-before"),("ip6tables","ufw6-before")):
            ns("server",cmd,"-A","INPUT","-j",prefix+"-input")
            ns("server",cmd,"-A","FORWARD","-j",prefix+"-forward")
            ns("server",cmd,"-P","FORWARD","DROP")
        ns("server","sysctl","-w","net.ipv4.ip_forward=1")
        ipn("client","route","add","8.8.8.8/32","dev","wg0")
        ipn("client","route","add","10.22.0.1/32","dev","wg0")
        ns("client","ping","-c","2","-W","2","8.8.8.8")
        for name in ("server","client"):
            hs=ns(name,"wg","show","wg0","latest-handshakes").stdout.split()
            check(int(hs[-1])>0,"Handshake absent")
            tr=ns(name,"wg","show","wg0","transfer").stdout.split()
            check(int(tr[-1])>0 and int(tr[-2])>0,"Transfer absent")
        check(ns("client","ping","-c","1","-W","1",str(n4[1]),ok=False).returncode!=0,"Host should be denied")
        check(ns("client","ping","-c","1","-W","1","10.22.0.1",ok=False).returncode!=0,"Private destination should be denied")
        # Real rule counter confirms the attempted host packet was filtered (not just lack of reachability).
        def positive_counter(table,chain,match):
            rows=ns("server","iptables","-t",table,"-L",chain,"-v","-n","-x").stdout.splitlines()
            return any(match in row and row.split()[0].isdigit() and int(row.split()[0])>0 for row in rows if row.split())
        check(positive_counter("filter","ufw-before-input","DROP"),"No input drop counted")
        check(positive_counter("filter","ufw-before-forward","DROP"),"No forward drop counted")
        check(positive_counter("nat","POSTROUTING","MASQUERADE"),"No NAT counted")
        # Revocation is synthetic only; confirm new traffic cannot cross.
        ns("server","wg","set","wg0","peer",d["devices"][0]["public_key"],"remove")
        check(ns("client","ping","-c","1","-W","1","8.8.8.8",ok=False).returncode!=0,"Revoked peer still passes")
        print("LAB PASS: actual kernel handshake, RX/TX, IPv4 NAT reachability, host/private deny, peer revoke; IPv6 egress NOT_RUN")
    finally:
        for name in ("client","server","wan"):run("ip","netns","del",name,ok=False)

def main():
    if len(sys.argv)==3 and sys.argv[1]=="--inner":
        inner(sys.argv[2]);return 0
    if os.environ.get("MATRESHKA_ISOLATED_LAB")!="YES":
        print("LAB NOT_RUN: explicit isolated-lab opt-in required");return 2
    if not hasattr(os,"geteuid") or os.geteuid()!=0 or any(not shutil.which(x) for x in ("ip","wg","wg-quick","iptables-restore","ip6tables-restore","unshare","ping")):
        print("LAB NOT_RUN: root, WireGuard tools and namespace capability required");return 2
    parent=os.readlink("/proc/self/ns/net")
    r=run("unshare","--mount","--propagation","private","--net","--",sys.executable,str(Path(__file__).resolve()),"--inner",parent,ok=False)
    if r.returncode:
        print("LAB BLOCKED/FAIL: isolated child could not complete. No host network mutation.");return 1
    print(r.stdout.strip());return 0
if __name__=="__main__":
    try: sys.exit(main())
    except (RuntimeError,ValueError,OSError,subprocess.SubprocessError):
        print("LAB BLOCKED/FAIL: no live server touched; see test environment.");sys.exit(1)
