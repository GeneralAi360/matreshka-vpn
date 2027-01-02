"""Disposable Linux namespace guard proof; never execute on an operator VPS."""
import json,os,shutil,subprocess,sys,tempfile,time
from pathlib import Path
def run(*argv, data=None, ok=True):
    r=subprocess.run(argv,input=data,capture_output=True,text=True,timeout=20)
    if ok and r.returncode:raise RuntimeError("Lab command failed: "+argv[0])
    return r
def ns(name,*argv,ok=True):return run("ip","netns","exec",name,*argv,ok=ok)
def ipn(name,*args):return run("ip","-n",name,*args)
def check(ok,msg):
    if not ok:raise RuntimeError(msg)
def inner(parent):
    check(os.environ.get("MATRESHKA_KILL_LAB")=="YES","Opt-in required")
    check(os.readlink(f"/proc/{os.getppid()}/ns/net")==parent,"Parent not verified")
    check(os.readlink("/proc/self/ns/net")!=parent,"Not isolated")
    check([x["ifname"] for x in json.loads(run("ip","-j","link").stdout)]==["lo"],"External links found")
    run("ip","link","set","lo","up")
    for n in ("mkapp","mkserver"):run("ip","netns","add",n);ipn(n,"link","set","lo","up")
    addresses=("198.51.100.99","fd99::99")
    def ping_app(addr,expected):
        actual=ns("mkapp","ping","-c","1","-W","1",addr,ok=False).returncode==0
        check(actual==expected,"App ping differs from expected state "+("v6" if ":" in addr else "v4"))
    def physical_control():
        for addr in addresses:run("ping","-c","1","-W","2",addr)
    def assert_only(links):
        actual={x["ifname"] for x in json.loads(ipn("mkapp","-j","link","show").stdout)}
        check(actual==set(links),"App namespace has unintended interface")
    helper = str(Path(__file__).with_name("lab_datagrams.py").resolve())
    device = str(Path(__file__).resolve().parents[1] / "scripts/device_check.py")
    def udp(addr,expected):
        ns("mkapp",sys.executable,helper,addr,"up" if expected else "down")
    def verify_guard(expected):
        result = ns("mkapp",sys.executable,device,ok=False)
        check(result.returncode == (0 if expected else 2), "Guard exit")
        check(json.loads(result.stdout)["guard"] == ("PASS" if expected else "FAIL"), "Guard state")
    # Install before any app link exists. Survives link removal and recreation.
    run("ip","netns","exec","mkapp","nft","-f","-",data="""
table inet matreshka {
 chain output {
  type filter hook output priority 0; policy drop;
  oifname { "lo", "wg0" } accept
  counter drop
 }
}
""")
    verify_guard(False)
    def app_probes(expected):
        for addr in addresses:ping_app(addr,expected);udp(addr,expected)
    udp_server=None
    try:
        run("ip","link","add","mkphys","type","veth","peer","name","mkpeer")
        run("ip","link","set","mkpeer","netns","mkserver")
        run("ip","addr","add","192.0.2.2/24","dev","mkphys")
        run("ip","addr","add","fdbe::2/64","dev","mkphys","nodad")
        run("ip","link","set","mkphys","up")
        ipn("mkserver","addr","add","192.0.2.1/24","dev","mkpeer")
        ipn("mkserver","addr","add","fdbe::1/64","dev","mkpeer","nodad")
        ipn("mkserver","link","set","mkpeer","up")
        ipn("mkserver","addr","add","198.51.100.99/32","dev","lo")
        ipn("mkserver","addr","add","fd99::99/128","dev","lo","nodad")
        run("ip","route","add","198.51.100.99/32","via","192.0.2.1")
        run("ip","-6","route","add","fd99::99/128","via","fdbe::1")
        udp_server=subprocess.Popen(["ip","netns","exec","mkserver",sys.executable,helper,"serve"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(.3);check(udp_server.poll() is None,"UDP server unavailable")
        physical_control()
        assert_only(("lo",));app_probes(False)
        print("KILL LAB initial disconnected: no app external interface, IPv4/IPv6/UDP blocked; physical control reachable")
        def configure_tunnel():
            with tempfile.TemporaryDirectory() as tmp:
                s=Path(tmp)/"s";a=Path(tmp)/"a"
                for p in (s,a):
                    p.touch(mode=0o600);p.write_text(run("wg","genkey").stdout)
                spub=run("wg","pubkey",data=s.read_text()).stdout.strip();apub=run("wg","pubkey",data=a.read_text()).stdout.strip()
                ipn("mkserver","link","add","wg0","type","wireguard")
                ns("mkserver","wg","set","wg0","private-key",str(s),"listen-port","51820","peer",apub,"allowed-ips","10.70.0.2/32,fd70::2/128")
                ipn("mkserver","addr","add","10.70.0.1/24","dev","wg0")
                ipn("mkserver","addr","add","fd70::1/64","dev","wg0","nodad")
                ipn("mkserver","link","set","wg0","up")
                # WireGuard UDP socket is born in physical namespace, then interface
                # moves to app namespace. App cannot access physical routes or links.
                run("ip","link","add","wg0","type","wireguard")
                run("ip","link","set","wg0","netns","mkapp")
                ns("mkapp","wg","set","wg0","private-key",str(a),"peer",spub,"endpoint","192.0.2.1:51820","allowed-ips","0.0.0.0/0,::/0")
                ipn("mkapp","addr","add","10.70.0.2/32","dev","wg0")
                ipn("mkapp","addr","add","fd70::2/128","dev","wg0","nodad")
                ipn("mkapp","link","set","wg0","up")
                ipn("mkapp","route","add","default","dev","wg0")
                ipn("mkapp","-6","route","add","default","dev","wg0")
        configure_tunnel()
        assert_only(("lo","wg0"));app_probes(True)
        check(int(ns("mkapp","wg","show","wg0","latest-handshakes").stdout.split()[-1])>0,"No handshake")
        verify_guard(True)
        # A newly attached real veth with a more specific route must be dropped.
        ipn("mkapp","link","add","other","type","veth","peer","name","alt")
        ipn("mkapp","link","set","alt","netns","mkserver")
        for name,dev,last in (("mkapp","other","2"),("mkserver","alt","1")):
            ipn(name,"addr","add","192.0.2.4"+last+"/30","dev",dev)
            ipn(name,"addr","add","fd42::"+last+"/64","dev",dev,"nodad")
            ipn(name,"link","set",dev,"up")
        verify_guard(False)
        ipn("mkapp","route","add",addresses[0]+"/32","via","192.0.2.41")
        ipn("mkapp","-6","route","add",addresses[1]+"/128","via","fd42::1")
        app_probes(False)
        import re
        check(re.search(r"counter packets [1-9]", ns("mkapp","nft","list","table","inet","matreshka").stdout), "No drops")
        ipn("mkapp","link","del","other")
        app_probes(True)
        verify_guard(True)
        print("KILL LAB interface change: nft drop, DNS/UDP/STUN checked, WG restored")
        print("KILL LAB connected: WireGuard kernel handshake and dual-stack ICMP/UDP reachability")
        ipn("mkserver","link","set","wg0","down")
        physical_control();app_probes(False);assert_only(("lo","wg0"))
        print("KILL LAB endpoint loss: application IPv4/IPv6/UDP blocked, ordinary physical control reachable")
        # Re-create both synthetic WG interfaces with fresh keys after deliberate
        # endpoint loss. The app namespace has only loopback during rebuild.
        # This proves manual re-establishment, not OS automatic reconnect.
        ipn("mkapp","link","del","wg0")
        ipn("mkserver","link","del","wg0")
        assert_only(("lo",));app_probes(False);physical_control()
        configure_tunnel()
        assert_only(("lo","wg0"));app_probes(True)
        verify_guard(True)
        print("KILL LAB manual reconnect/rebuild: dual-stack and UDP restored only via WG")
        # Keep the test ULA when Linux tears down IPv6 state on link-down.
        ns("mkapp","sysctl","-qw","net.ipv6.conf.wg0.keep_addr_on_down=1")
        ipn("mkapp","link","set","wg0","down")
        app_probes(False);physical_control()
        print("KILL LAB manual interface down: app blocked, physical control reachable")
        tool = str(Path(device).with_name("recover_namespace.py"))
        for gateway, expected in (("10.70.0.123", "BLOCKED"), ("10.70.0.1", "TUNNEL_RESTORED_RECHECK_REQUIRED")):
            restored = run("ip","netns","exec","mkapp",sys.executable,tool,"--restore-wg0",
                           data=gateway+"\n", ok=False)
            check(json.loads(restored.stdout)["status"] == expected, "Recovery status mismatch")
            verify_guard(expected != "BLOCKED")
            if expected != "BLOCKED":
                time.sleep(2)  # allow IPv6 duplicate-address detection after reactivation
            app_probes(expected != "BLOCKED")
            print("KILL LAB recovery", expected)
        ipn("mkapp","link","del","wg0");assert_only(("lo",));app_probes(False)
        print("KILL LAB interface removed: application remains disconnected; persistent OS reboot/sleep/GUI/AI/browser-WebRTC/system-DNS NOT_RUN")
        print("KILL SWITCH LAB PASS: real Linux isolated runtime topology; not a whole-device or physical-client guarantee")
    finally:
        if udp_server and udp_server.poll() is None:udp_server.terminate();udp_server.wait(timeout=5)
        for n in ("mkapp","mkserver"):run("ip","netns","del",n,ok=False)
def main():
    if len(sys.argv)==3 and sys.argv[1]=="--inner":inner(sys.argv[2]);return 0
    if os.environ.get("MATRESHKA_KILL_LAB")!="YES" or not hasattr(os,"geteuid") or os.geteuid()!=0 or any(not shutil.which(x) for x in ("ip","wg","ping","unshare","nft")):
        print("KILL SWITCH LAB NOT_RUN: disposable root namespace and tools required");return 2
    parent=os.readlink("/proc/self/ns/net")
    r=subprocess.run(["unshare","--mount","--propagation","private","--net","--",sys.executable,str(Path(__file__).resolve()),"--inner",parent],capture_output=True,text=True,timeout=140)
    print(r.stdout.strip())
    if r.returncode:print("KILL SWITCH LAB BLOCKED/FAIL")
    return r.returncode
if __name__=="__main__":
    try:sys.exit(main())
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as e:print("KILL SWITCH LAB BLOCKED/FAIL:",str(e));sys.exit(1)
