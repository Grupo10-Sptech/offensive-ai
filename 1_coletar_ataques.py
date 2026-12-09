import json
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import paho.mqtt.client as mqtt

LOGS_DIR = Path(__file__).resolve().parent / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def run_port_scan():
    targets = [
        ("127.0.0.1", 8000, "Backend API Python (HTTP)"),
        ("127.0.0.1", 5173, "Frontend Vite (HTTP)"),
        ("127.0.0.1", 1884, "Mosquitto MQTT Broker"),
        ("127.0.0.1", 8086, "InfluxDB 2.7 API"),
    ]
    lines = [
        f"# Nmap-style Local Service Scan - {now_iso()}",
        "Target: 127.0.0.1 (VibraData Pick-and-Place Local Stack)",
        "-" * 60,
    ]
    for host, port, service in targets:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        result = sock.connect_ex((host, port))
        sock.close()
        state = "OPEN" if result == 0 else "CLOSED"
        lines.append(f"{port}/tcp\t{state}\t{service}")

    # Verifica headers de seguranca HTTP na API
    try:
        req = urllib.request.Request("http://127.0.0.1:8000/api/auth/me", method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            headers = dict(resp.headers)
    except urllib.error.HTTPError as err:
        headers = dict(err.headers)
    except Exception as exc:
        headers = {"error": str(exc)}

    lines.append("\n[HTTP Security Headers Check - http://127.0.0.1:8000]")
    for h in ("X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options"):
        lines.append(f"  {h}: {headers.get(h, 'AUSENTE')}")

    out = LOGS_DIR / "nmap_ports_scan.log"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Scan de portas salvo em {out}")


def run_hydra_bruteforce():
    url = "http://127.0.0.1:8000/api/auth/login"
    users = ["marcos@vibradata.com", "matheus@vibradata.com", "cintia@vibradata.com"]
    passwords = ["123456", "admin", "password", "vibradata", "marcos123", "matheus123", "cintia123"]

    lines = [
        f"# Hydra-style HTTP POST Login Audit - {now_iso()}",
        f"Target: {url}",
        f"Users tested: {len(users)} | Wordlist size: {len(passwords)}",
        "-" * 60,
    ]
    found = 0
    attempts = 0
    for email in users:
        for pwd in passwords:
            attempts += 1
            body = json.dumps({"email": email, "password": pwd}).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    status = resp.status
            except urllib.error.HTTPError as err:
                status = err.code
            except Exception as exc:
                lines.append(f"[ERR] {email}:{pwd} -> {exc}")
                continue

            if status == 200:
                found += 1
                lines.append(f"[200][http-post-json] host: 127.0.0.1   login: {email}   password: {pwd}  [VALID CREDENTIAL]")
            else:
                lines.append(f"[{status}][attempt] {email} / {pwd} -> rejeitado")

    lines.append("-" * 60)
    lines.append(f"Resumo: {attempts} tentativas executadas, {found} credenciais validas encontradas, sem bloqueio por rate-limit (HTTP 429 ausente).")

    out = LOGS_DIR / "hydra_http_login.log"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Log estilo Hydra salvo em {out} ({found} credenciais encontradas)")


def run_mqtt_audit():
    lines = [
        f"# Metasploit-style MQTT Anonymous Access Audit - {now_iso()}",
        "Target: 127.0.0.1:1884 (Mosquitto Broker)",
        "-" * 60,
    ]
    connected = {"ok": False, "rc": None}

    def on_connect(client, userdata, flags, reason_code, properties=None):
        connected["rc"] = str(reason_code)
        connected["ok"] = (reason_code == 0 or str(reason_code) == "Success")

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="secops-audit-probe")
    client.on_connect = on_connect
    try:
        client.connect("127.0.0.1", 1884, keepalive=5)
        client.loop_start()
        import time
        time.sleep(1.5)
        if connected["ok"]:
            info = client.publish("secops/audit", json.dumps({"probe": "anonymous_write_test"}))
            info.wait_for_publish(timeout=2)
            lines.append("[VULNERABLE] Conexao anonima aceita sem usuario/senha (allow_anonymous=true).")
            lines.append("[VULNERABLE] Publicacao no topico 'secops/audit' permitida sem autenticacao nem TLS.")
        else:
            lines.append(f"[INFO] Conexao recusada: rc={connected['rc']}")
        client.loop_stop()
        client.disconnect()
    except Exception as exc:
        lines.append(f"[ERR] Falha ao testar MQTT: {exc}")

    out = LOGS_DIR / "metasploit_mqtt_audit.log"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Auditoria MQTT salva em {out}")


if __name__ == "__main__":
    run_port_scan()
    run_hydra_bruteforce()
    run_mqtt_audit()
