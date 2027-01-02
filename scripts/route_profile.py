"""Generate a local, non-executable profile and a separate redacted handoff."""
import json
import sys
from pathlib import Path
from chrome_profile import flags
from privacy_gate import STATES, CHANNELS, REMOTE_STATES
from vpn_plan import Invalid, require


def choose(prompt, choices):
    answer = input("❓ " + prompt + " ").strip().lower()
    require(answer in choices, "Unknown choice")
    return answer


def prepare(parent, mode, app):
    require((mode, app) in {("APP", "chrome"), ("APP", "firefox"),
                            ("ALL", "wireguard"), ("REMOTE", "vscode")}, "Pair")
    directory = parent / ("matreshka-" + app + ".local")
    directory.mkdir(mode=0o700)
    if app == "firefox":
        prefs = {"network.proxy.type": 1, "network.proxy.socks": "127.0.0.1",
                 "network.proxy.socks_port": 1080, "network.proxy.socks_version": 5,
                 "network.proxy.socks_remote_dns": True, "network.proxy.no_proxies_on": "",
                 "network.proxy.failover_direct": False, "media.peerconnection.enabled": False,
                 "network.http.http3.enable": False, "network.trr.mode": 5}
        (directory / "user.js").write_text("".join(
            f'user_pref("{key}", {json.dumps(value)});\n' for key, value in prefs.items()),
            encoding="utf-8")
    args = {"firefox": ["-no-remote", "-profile", str(directory), "about:blank"],
            "vscode": ["--user-data-dir", str(directory), "--profile", "Matreshka"],
            "wireguard": []}
    argv = flags(directory, 1080) if app == "chrome" else args[app]
    (directory / "plan.json").write_text(json.dumps(dict(
        mode=mode, application=app, arguments=argv, autostart=False), indent=2), encoding="utf-8")
    evidence = dict(mode=mode, ai_location={"ALL":"local","REMOTE":"remote","APP":"none"}[mode],
                    browser_route="APP" if mode == "APP" else "NONE", evidence_scope="unknown",
                    owner_confirmed=False, local_ai_closed=False, system_guard="NOT_RUN",
                    browser_guard="NOT_RUN", inventory="NOT_RUN",
                    ai_checks={}, browser_checks={}, remote_checks={})
    key = {"APP":"browser_checks","ALL":"ai_checks","REMOTE":"remote_checks"}[mode]
    states, channels = (REMOTE_STATES, ("route",)) if mode == "REMOTE" else (STATES, CHANNELS)
    evidence[key] = {s: dict.fromkeys(channels, "NOT_RUN") for s in states}
    (directory / "checks.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    return dict(schema="matreshka.readiness.v1", mode=mode, runtime=app, readiness="NOT_RUN",
                launch_authorized=False, network_executed=False)


def main():
    try:
        mode = choose("Что защищаем? all — устройство, app — браузер, remote — процесс VPS",
                      ("all", "app", "remote")).upper()
        app = {"ALL":"wireguard", "REMOTE":"vscode"}.get(mode)
        if mode == "APP":
            app = choose("Какой отдельный профиль создать? chrome / firefox", ("chrome","firefox"))
        choose(f"📁 Создать новый каталог matreshka-{app}.local здесь? да / нет", ("да",))
        print(json.dumps(prepare(Path.cwd(), mode, app)))
        return 0
    except (EOFError, KeyboardInterrupt, OSError, Invalid, ValueError):
        print(json.dumps(dict(readiness="BLOCKED", launch_authorized=False)))
        return 2


if __name__ == "__main__":
    sys.exit(main())
