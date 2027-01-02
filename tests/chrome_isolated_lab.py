"""Real Chromium HTTP(S) browser test in a disposable network namespace.
Synthetic test origin and SOCKS server only. No owner browser, SSH, Internet or VPS."""
import base64, hashlib, http.server, json, os, select, shutil, socket, socketserver, ssl, struct, subprocess, sys, tempfile, threading, time, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from chrome_profile import flags
from ssh_access import build as build_ssh
def check(ok,msg):
    if not ok:raise RuntimeError(msg)
def run(argv,**kw):
    return subprocess.run(argv,capture_output=True,timeout=40,**kw)
def recv(s,n):
    out=b""
    while len(out)<n:
        a=s.recv(n-len(out))
        if not a:raise EOFError
        out+=a
    return out

def inner(parent):
    check(os.environ.get("MATRESHKA_CHROME_LAB")=="YES","opt-in missing")
    check(os.readlink(f"/proc/{os.getppid()}/ns/net")==parent,"parent not verified")
    check(os.readlink("/proc/self/ns/net")!=parent,"not isolated")
    links=json.loads(run(["ip","-j","link"]).stdout)
    check([x["ifname"] for x in links]==["lo"],"external interfaces found")
    check(run(["ip","link","set","lo","up"]).returncode==0,"loopback setup")
    chrome=next((shutil.which(x) for x in ("google-chrome","google-chrome-stable","chromium") if shutil.which(x)),None)
    check(chrome,"browser unavailable")
    seen=[];requests=[]
    class Origin(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            seen.append((self.path,self.client_address[0]))
            b=b"<html><body>MATRESHKA_SYNTHETIC_OK</body></html>"
            if self.path.startswith("/ice/"):
                port = int(self.path.split("/")[-1])
                b = b"""<script>
                const pc = new RTCPeerConnection({iceServers:[{urls:'stun:192.0.2.8:%d'}]});
                pc.createDataChannel('test');
                pc.onicegatheringstatechange = () => {
                    if (pc.iceGatheringState === 'gathering') fetch('/started/%d');
                };
                pc.createOffer().then(offer => pc.setLocalDescription(offer));
                </script>""" % (port, port)
            self.send_response(200);self.send_header("Content-Type","text/html");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    class Socks(socketserver.BaseRequestHandler):
        def handle(self):
            sock=self.request;sock.settimeout(5)
            try:
                version,n=recv(sock,2);check(version==5,"SOCKS version");recv(sock,n);sock.sendall(b"\x05\x00")
                v,cmd,_,atyp=recv(sock,4);check(v==5 and cmd==1,"connect only")
                if atyp==3:host=recv(sock,recv(sock,1)[0]).decode("ascii")
                elif atyp==1:host=socket.inet_ntoa(recv(sock,4))
                else:return
                port=struct.unpack("!H",recv(sock,2))[0]
                requests.append((host,port,atyp))
                if host not in {"vpn.test","127.0.0.1"} or port not in ports:
                    sock.sendall(b"\x05\x02\x00\x01"+b"\x00"*6);return
                with socket.create_connection(("127.0.0.1",port),timeout=5,source_address=("127.0.0.2",0)) as dest:
                    sock.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
                    while True:
                        ready,_,_=select.select([sock,dest],[],[],5)
                        if not ready:return
                        for src in ready:
                            chunk=src.recv(65536)
                            if not chunk:return
                            (dest if src is sock else sock).sendall(chunk)
            except (OSError,EOFError,RuntimeError,ValueError):return
    class Threaded(socketserver.ThreadingTCPServer):
        daemon_threads=True;allow_reuse_address=True
    def serve(s):
        threading.Thread(target=s.serve_forever,daemon=True).start();return s
    with tempfile.TemporaryDirectory() as work:
        t=Path(work);key=t/"test-key.pem";cert=t/"test-cert.pem"
        r=run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=vpn.test","-addext","subjectAltName=DNS:vpn.test,IP:127.0.0.1","-keyout",str(key),"-out",str(cert)])
        check(r.returncode==0,"synthetic cert")
        public=run(["openssl","x509","-in",str(cert),"-pubkey","-noout"]).stdout
        der=run(["openssl","pkey","-pubin","-outform","DER"],input=public).stdout
        pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
        web=serve(http.server.ThreadingHTTPServer(("127.0.0.1",0),Origin))
        tls=http.server.ThreadingHTTPServer(("127.0.0.1",0),Origin)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        tls.socket=ctx.wrap_socket(tls.socket,server_side=True);serve(tls)
        ports={web.server_port,tls.server_port};socks=serve(Threaded(("127.0.0.1",0),Socks));proxy_port=socks.server_address[1]
        def browser(label,url,proxy):
            profile=t/label
            args=flags(profile,proxy_port)[:-1] if proxy else ["--user-data-dir="+str(profile),"--no-proxy-server"]
            # ONLY in the empty root-owned disposable namespace for synthetic pages.
            r=run([chrome,"--headless","--no-sandbox","--disable-gpu","--disable-background-networking","--disable-component-update","--disable-sync","--disable-extensions","--no-first-run","--no-default-browser-check","--ignore-certificate-errors-spki-list="+pin,"--dump-dom",*args,url])
            return b"MATRESHKA_SYNTHETIC_OK" in r.stdout
        def devtools():
            profile=t/"cdp-only"
            proc=subprocess.Popen([chrome,"--headless","--no-sandbox","--disable-gpu","--disable-background-networking","--disable-component-update","--remote-debugging-port=0","--remote-debugging-address=127.0.0.1",*flags(profile,proxy_port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                marker=profile/"DevToolsActivePort"
                for _ in range(100):
                    if marker.exists():break
                    check(proc.poll() is None,"Chrome CDP exited")
                    time.sleep(.1)
                check(marker.exists(),"CDP port missing")
                port=int(marker.read_text().splitlines()[0])
                rows=run(["ss","-ltnH"]).stdout.decode().splitlines()
                matched=[row.split()[3] for row in rows if row.split()[3].endswith(":"+str(port))]
                check(matched==["127.0.0.1:"+str(port)],"CDP listener not strictly loopback")
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(f"http://127.0.0.1:{port}/json/version",timeout=3) as resp:
                    check("webSocketDebuggerUrl" in json.load(resp),"CDP metadata missing")
                print("CHROME CDP LAB PASS: separate fresh profile, ephemeral localhost-only debug listener, no personal session")
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        def actual_ssh():
            # This runs only inside the verified empty network namespace.
            # Temporary host/client keys; no account changes or host sshd config.
            import pwd
            user=os.environ.get("SUDO_USER","")
            sshd=shutil.which("sshd")
            if not sshd or not user or user=="root" or not Path("/run/sshd").is_dir():
                print("SSH CHROME LAB NOT_RUN: non-root CI user or isolated sshd prerequisites missing")
                return
            try: pwd.getpwnam(user)
            except KeyError:
                print("SSH CHROME LAB NOT_RUN: CI username unavailable");return
            ssh_dir=t/"ssh-lab";ssh_dir.mkdir(mode=0o711)
            # Permit the non-root isolated runner account to read only synthetic public credentials.
            t.chmod(0o711)
            hkey=ssh_dir/"host";ikey=ssh_dir/"identity";auth=ssh_dir/"authorized_keys";known=ssh_dir/"known_hosts"
            for key in (hkey,ikey):
                check(run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)]).returncode==0,"lab keygen")
            auth.write_text(ikey.with_suffix(".pub").read_text());auth.chmod(0o644)
            def free_port():
                with socket.socket() as temp:
                    temp.bind(("127.0.0.1",0));return temp.getsockname()[1]
            server_port,local_port=free_port(),free_port()
            while local_port==server_port:local_port=free_port()
            # Synthetic global-shaped IPv4 inside the isolated loopback ONLY,
            # so production endpoint validation is exercised without sending packets outside.
            check(run(["ip","addr","add","8.8.8.8/32","dev","lo"]).returncode==0,"lab alias")
            known.write_text(f"[8.8.8.8]:{server_port} "+hkey.with_suffix(".pub").read_text())
            cfg=ssh_dir/"sshd_config"
            cfg.write_text("\n".join([
                f"Port {server_port}","ListenAddress 8.8.8.8",f"HostKey {hkey}",f"PidFile {ssh_dir/'pid'}",
                f"AuthorizedKeysFile {auth}",f"AllowUsers {user}","PermitRootLogin no","PasswordAuthentication no",
                "KbdInteractiveAuthentication no","AuthenticationMethods publickey","UsePAM yes","StrictModes no",
                "AllowTcpForwarding local","GatewayPorts no","AllowAgentForwarding no","X11Forwarding no","PermitTTY no","MaxSessions 0",
                f"PermitOpen 127.0.0.1:{web.server_port}","LogLevel ERROR",""
            ]))
            check(run([sshd,"-t","-f",str(cfg)]).returncode==0,"synthetic sshd config")
            # StrictModes=no is ONLY for the synthetic root-generated temporary auth file
            # below /tmp (which sshd otherwise rejects as a parent). Client host-key
            # checking remains strict; never apply this server config on an owner VPS.
            daemon=subprocess.Popen([sshd,"-D","-e","-f",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            client=None
            def wait_port(host,port,process):
                for _ in range(100):
                    if process.poll() is not None:return False
                    try:
                        with socket.create_connection((host,port),timeout=.2):return True
                    except OSError:time.sleep(.05)
                return False
            def stop(process):
                if process and process.poll() is None:
                    process.terminate()
                    try:process.wait(timeout=5)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
            try:
                check(wait_port("8.8.8.8",server_port,daemon),"synthetic sshd listen")
                argv=build_ssh("8.8.8.8",user,server_port,ikey,known,"proxy",local_port,shutil.which("ssh"))
                argv.insert(1,"-vv")
                with (ssh_dir/"synthetic-trace").open("w") as trace:
                    client=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=trace)
                    if not wait_port("127.0.0.1",local_port,client):
                        # Only synthetic trace; print fixed diagnostic categories, not raw credentials.
                        trace.flush()
                        summary=(ssh_dir/"synthetic-trace").read_text()
                        for category in ("Permission denied","Host key verification failed","Connection refused","Bad configuration option","administratively prohibited","Connection closed","no matching"):
                            if category.lower() in summary.lower():print("SSH LAB CATEGORY:",category)
                        raise RuntimeError("actual SSH forwarding unavailable")
                    def ssh_browser(label,path,proxy):
                        profile=t/label
                        launch_flags=flags(profile,local_port)[:-1] if proxy else ["--user-data-dir="+str(profile),"--no-proxy-server"]
                        r=run([chrome,"--headless","--no-sandbox","--disable-gpu","--disable-background-networking","--disable-component-update","--no-first-run","--no-default-browser-check","--dump-dom",*launch_flags,f"http://127.0.0.1:{web.server_port}/{path}"])
                        return b"MATRESHKA_SYNTHETIC_OK" in r.stdout
                    check(ssh_browser("ssh-profile","ssh-on",True),"actual OpenSSH dynamic HTTP failed")
                    stop(client)
                    check(not ssh_browser("ssh-profile","ssh-down",True),"SSH loss fallback")
                    check(not any(path=="/ssh-down" for path,_ in seen),"SSH-drop direct origin hit")
                    check(ssh_browser("ssh-control","ssh-direct",False),"direct control failed")
                log=(ssh_dir/"synthetic-trace").read_text()
                check("dynamic request: socks5 host 127.0.0.1" in log,"actual SSH dynamic channel not observed")
                check(any(path=="/ssh-on" for path,_ in seen),"actual SSH origin missing")
                print("SSH CHROME LAB PASS: actual OpenSSH pinned host key, dynamic loopback SOCKS, Chrome HTTP, tunnel termination blocks same profile, direct control remains")
            finally:
                stop(client);stop(daemon)
                run(["ip","addr","del","8.8.8.8/32","dev","lo"])
        try:
            from ice_lab import check_ice
            check_ice(chrome, t, flags, proxy_port, run, check, seen, web.server_port)
            devtools()
            check(browser("http-proxied",f"http://vpn.test:{web.server_port}/http-on",True),"HTTP proxy failed")
            check(("/http-on","127.0.0.2") in seen,"HTTP did not traverse proxy")
            check(("vpn.test",web.server_port,3) in requests,"SOCKS domain not forwarded")
            check(browser("tls-proxied",f"https://vpn.test:{tls.server_port}/tls-on",True),"HTTPS proxy failed")
            check(("/tls-on","127.0.0.2") in seen,"HTTPS did not traverse proxy")
            check(browser("control-before",f"http://127.0.0.1:{web.server_port}/direct-before",False),"direct control failed")
            check(("/direct-before","127.0.0.1") in seen,"direct control origin wrong")
            socks.shutdown();socks.server_close()
            check(not browser("http-proxied",f"http://127.0.0.1:{web.server_port}/must-not-http",True),"HTTP direct fallback")
            check(not browser("tls-proxied",f"https://127.0.0.1:{tls.server_port}/must-not-tls",True),"HTTPS direct fallback")
            check(not any(path.startswith("/must-not") for path,_ in seen),"origin saw fallback")
            check(browser("control-after",f"http://127.0.0.1:{web.server_port}/direct-after",False),"direct control down")
            check(("/direct-after","127.0.0.1") in seen,"direct control after wrong")
            restored=serve(Threaded(("127.0.0.1",proxy_port),Socks))
            try:
                check(browser("http-proxied",f"http://vpn.test:{web.server_port}/restored",True),"proxy restore failed")
                check(("/restored","127.0.0.2") in seen,"restored request did not traverse proxy")
            finally:restored.shutdown();restored.server_close()
            actual_ssh()
            print("CHROME LAB PASS: real Chrome HTTP/HTTPS over synthetic SOCKS5, hostname forwarded, proxy-down no direct origin hit, ordinary direct control stays reachable; production SSH/VPS/DNS/WebRTC/UDP NOT_RUN")
        finally:
            for server in (web,tls):server.shutdown();server.server_close()
    return 0
def main():
    if len(sys.argv)==3 and sys.argv[1]=="--inner":return inner(sys.argv[2])
    if os.environ.get("MATRESHKA_CHROME_LAB")!="YES" or not hasattr(os,"geteuid") or os.geteuid()!=0:
        print("CHROME LAB NOT_RUN: disposable root namespace opt-in required");return 2
    parent=os.readlink("/proc/self/ns/net")
    r=subprocess.run(["unshare","--mount","--propagation","private","--net","--",sys.executable,str(Path(__file__).resolve()),"--inner",parent],capture_output=True,text=True,timeout=300)
    print(r.stdout.strip())
    if r.returncode:print("CHROME LAB BLOCKED/FAIL: isolated child could not complete")
    return r.returncode
if __name__=="__main__":
    try:sys.exit(main())
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as e:
        print("CHROME LAB BLOCKED/FAIL:",str(e));sys.exit(1)
