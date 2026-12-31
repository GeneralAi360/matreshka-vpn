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
        check(actual==expected,"App ping differs from expected state")
    def physical_control():
        for addr in addresses:run("ping","-c","1","-W","2",addr)
    def assert_only(links):
        actual={x["ifname"] for x in json.loads(ipn("mkapp","-j","link","show").stdout)}
        check(actual==set(links),"App namespace has unintended interface")
    def udp(addr,expected):
        code="import socket,sys; a=sys.argv[1]; s=socket.socket(socket.AF_INET6 if ':' in a else socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1.0); s.sendto(b'guard-test',(a,5353)); assert s.recv(128)==b'guard-test'"
        actual=ns("mkapp",sys.executable,"-c",code,addr,ok=False).returncode==0
        check(actual==expected,"App UDP differs from expected state")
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
        code="""import socket,select
s4=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s4.bind(('198.51.100.99',5353))
s6=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s6.bind(('fd99::99',5353))
while True:
    for s in select.select([s4,s6],[],[])[0]:
        b,a=s.recvfrom(128);s.sendto(b,a)
"""
        udp_server=subprocess.Popen(["ip","netns","exec","mkserver",sys.executable,"-c",code],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(.3);check(udp_server.poll() is None,"UDP server unavailable")
        physical_control()
        assert_only(("lo",));app_probes(False)
        print("KILL LAB initial disconnected: no app external interface, IPv4/IPv6/UDP blocked; physical control reachable")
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
        assert_only(("lo","wg0"));app_probes(True)
        check(int(ns("mkapp","wg","show","wg0","latest-handshakes").stdout.split()[-1])>0,"No handshake")
        print("KILL LAB connected: WireGuard kernel handshake and dual-stack ICMP/UDP reachability")
        ipn("mkserver","link","set","wg0","down")
        physical_control();app_probes(False);assert_only(("lo","wg0"))
        print("KILL LAB endpoint loss: application IPv4/IPv6/UDP blocked, ordinary physical control reachable")
        ipn("mkserver","link","set","wg0","up")
        # A server interface restart destroys its previous session keys. Reconnect
        # the app WireGuard interface inside the still-isolated namespace; never
        # add the physical interface as fallback.
        ipn("mkapp","link","set","wg0","down")
        assert_only(("lo","wg0"));app_probes(False)
        ipn("mkapp","link","set","wg0","up")
        ipn("mkapp","route","replace","default","dev","wg0")
        ipn("mkapp","-6","route","replace","default","dev","wg0")
        for attempt in range(10):
            try:app_probes(True);break
            except RuntimeError:
                if attempt==9:raise
                time.sleep(1)
        print("KILL LAB reconnect: dual-stack and UDP restored only via WG")
        ipn("mkapp","link","set","wg0","down")
        app_probes(False);physical_control()
        print("KILL LAB manual interface down: app blocked, physical control reachable")
        ipn("mkapp","link","del","wg0");assert_only(("lo",));app_probes(False)
        print("KILL LAB interface removed: application remains disconnected; persistent OS reboot/sleep/GUI/AI/WebRTC/DNS NOT_RUN")
        print("KILL SWITCH LAB PASS: real Linux isolated runtime topology; not a whole-device or physical-client guarantee")
    finally:
        if udp_server and udp_server.poll() is None:udp_server.terminate();udp_server.wait(timeout=5)
        for n in ("mkapp","mkserver"):run("ip","netns","del",n,ok=False)
def main():
    if len(sys.argv)==3 and sys.argv[1]=="--inner":inner(sys.argv[2]);return 0
    if os.environ.get("MATRESHKA_KILL_LAB")!="YES" or not hasattr(os,"geteuid") or os.geteuid()!=0 or any(not shutil.which(x) for x in ("ip","wg","ping","unshare")):
        print("KILL SWITCH LAB NOT_RUN: disposable root namespace and tools required");return 2
    parent=os.readlink("/proc/self/ns/net")
    r=subprocess.run(["unshare","--mount","--propagation","private","--net","--",sys.executable,str(Path(__file__).resolve()),"--inner",parent],capture_output=True,text=True,timeout=140)
    print(r.stdout.strip())
    if r.returncode:print("KILL SWITCH LAB BLOCKED/FAIL")
    return r.returncode
if __name__=="__main__":
    try:sys.exit(main())
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as e:print("KILL SWITCH LAB BLOCKED/FAIL:",str(e));sys.exit(1)
