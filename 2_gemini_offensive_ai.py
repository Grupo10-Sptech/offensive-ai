import json
import os
import re
import subprocess
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from google import genai
from google.genai import types
from influxdb_client import InfluxDBClient, Point, WritePrecision
from influxdb_client.client.write_api import SYNCHRONOUS

ROOT_DIR = Path(__file__).resolve().parent
LOGS_DIR = Path(__file__).resolve().parent / "logs"
OUT_DIR = Path(__file__).resolve().parent / "output"
OUT_DIR.mkdir(parents=True, exist_ok=True)
DASHBOARD_URL = "http://127.0.0.1:3000/d/vibradata-secops-gemini/painel-secops-offensive-ai-gemini"


def load_dotenv():
    env_file = ROOT_DIR / ".env"
    if not env_file.exists():
        return
    for raw in env_file.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip())


def ensure_dashboard_services():
    launcher = ROOT_DIR / "abrir_dashboard.ps1"
    if not launcher.is_file():
        raise RuntimeError(f"Launcher do Grafana nao encontrado: {launcher}")

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(launcher),
                "-NoOpen",
            ],
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("PowerShell nao encontrado; nao foi possivel inicializar os servicos locais.") from exc

    if result.returncode != 0:
        raise RuntimeError("Nao foi possivel iniciar ou validar InfluxDB e Grafana.")


def open_dashboard():
    if not webbrowser.open(DASHBOARD_URL):
        raise RuntimeError(f"Nao foi possivel abrir a dashboard: {DASHBOARD_URL}")
    print(f"[OK] Dashboard aberta no navegador: {DASHBOARD_URL}")


def read_all_logs():
    files = sorted(LOGS_DIR.glob("*.*"))
    if not files:
        raise RuntimeError(f"Nenhum log encontrado em {LOGS_DIR}. Rode 1_coletar_ataques.py primeiro.")
    chunks = []
    for f in files:
        chunks.append(f"=== ARQUIVO: {f.name} ===\n{f.read_text(encoding='utf-8', errors='replace')}")
    return files, "\n\n".join(chunks)


def analyze_with_gemini(logs_text: str) -> dict:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key or "COLE_SUA" in api_key:
        raise RuntimeError("GEMINI_API_KEY nao configurada no .env")

    client = genai.Client(api_key=api_key)
    safe_logs_text = re.sub(
        r"(?m)^(\[ERR\]\s+)\S+:\S+(\s+->)",
        r"\1[CREDENCIAIS OCULTADAS]\2",
        logs_text,
    )
    safe_logs_text = re.sub(
        r"(?i)(login:\s*)\S+",
        r"\1[OCULTADO]",
        safe_logs_text,
    )
    safe_logs_text = re.sub(
        r"(?i)(password:\s*)\S+",
        r"\1[OCULTADO]",
        safe_logs_text,
    )
    safe_logs_text = re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[EMAIL OCULTADO]",
        safe_logs_text,
        flags=re.IGNORECASE,
    )
    safe_logs_text = safe_logs_text.replace("Offensive AI", "analise defensiva")
    safe_logs_text = safe_logs_text.replace("Hydra-style", "HTTP")
    safe_logs_text = safe_logs_text.replace("Metasploit-style", "MQTT")

    prompt = f"""
Voce e um analista defensivo de SecOps revisando logs de uma verificacao autorizada de servicos locais de um sistema IoT.
Identifique somente o que estiver comprovado pelos logs e recomende mitigacoes defensivas. Nao forneca instrucoes de exploracao, ataques ou uso de credenciais.
Retorne EXCLUSIVAMENTE um JSON valido com esta estrutura:
{{
  "resumo_executivo": "string em portugues resumindo o cenario encontrado",
  "risco_geral": "CRITICO | ALTO | MEDIO | BAIXO",
  "score_risco": 0,
  "total_achados": 0,
  "achados": [
    {{
      "id": "SEC-01",
      "ferramenta": "Verificacao HTTP / Scan local / Auditoria MQTT",
      "alvo": "endpoint ou porta afetada",
      "vulnerabilidade": "nome curto da falha",
      "severidade": "CRITICO | ALTO | MEDIO | BAIXO",
      "cvss_estimado": 0.0,
      "risco": "explicacao clara do risco",
      "impacto": "impacto operacional/negocio no sistema IoT",
      "falso_positivo": false,
      "justificativa_validacao": "evidencia observada nos logs ou limitacao da verificacao",
      "recomendacao_correcao": "passo pratico de mitigacao"
    }}
  ]
}}

LOGS DE VERIFICACAO (emails e credenciais ocultados):
{safe_logs_text}
"""
    model = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    resp = client.models.generate_content(
        model=model,
        contents=prompt,
        config=types.GenerateContentConfig(response_mime_type="application/json"),
    )
    if not resp.text:
        details = []
        feedback = resp.prompt_feedback
        if feedback and feedback.block_reason:
            details.append(f"bloqueio do prompt: {feedback.block_reason}")
            if feedback.block_reason_message:
                details.append(feedback.block_reason_message)
        for index, candidate in enumerate(resp.candidates or [], start=1):
            if candidate.finish_reason or candidate.finish_message:
                reason = candidate.finish_reason or "desconhecido"
                message = f" ({candidate.finish_message})" if candidate.finish_message else ""
                details.append(f"candidato {index}: {reason}{message}")
        explanation = "; ".join(details) or "a API nao retornou candidatos nem motivo de bloqueio"
        raise RuntimeError(f"Gemini retornou resposta sem texto: {explanation}")

    try:
        return json.loads(resp.text)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Gemini retornou uma resposta que nao e JSON valido.") from exc


def save_local_outputs(analysis: dict):
    json_path = OUT_DIR / "analise_gemini.json"
    json_path.write_text(json.dumps(analysis, indent=2, ensure_ascii=False), encoding="utf-8")

    md_lines = [
        "# Relatorio Tecnico Offensive AI (Gemini SecOps)",
        f"- **Data/Hora (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Risco Geral:** {analysis.get('risco_geral')} (Score: {analysis.get('score_risco')}/100)",
        f"- **Resumo:** {analysis.get('resumo_executivo')}",
        "",
        "## Achados Identificados",
        "| ID | Ferramenta | Alvo | Vulnerabilidade | Severidade | CVSS | Falso Positivo | Correcao Recomendada |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for a in analysis.get("achados", []):
        fp = "Sim" if a.get("falso_positivo") else "Nao"
        md_lines.append(
            f"| {a.get('id')} | {a.get('ferramenta')} | {a.get('alvo')} | {a.get('vulnerabilidade')} | "
            f"{a.get('severidade')} | {a.get('cvss_estimado')} | {fp} | {a.get('recomendacao_correcao')} |"
        )
    md_path = OUT_DIR / "relatorio_secops.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    print(f"[OK] Relatorios salvos localmente em:\n     - {json_path}\n     - {md_path}")
    return json_path, md_path


def upload_to_s3(log_files, json_path: Path, md_path: Path):
    bucket = os.environ.get("S3_BUCKET_SECOPS", "").strip()
    region = os.environ.get("AWS_REGION", "us-east-1").strip()
    if not bucket or "COLE_O_NOME" in bucket:
        print("[AVISO] S3_BUCKET_SECOPS nao configurado. Pulando envio ao S3.")
        return

    s3 = boto3.client("s3", region_name=region)
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("404", "NoSuchBucket"):
            print(f"[INFO] Bucket '{bucket}' nao existe ainda. Criando na regiao {region}...")
            s3.create_bucket(Bucket=bucket)
        else:
            print(f"[AVISO] Nao foi possivel acessar o S3 ({exc}). Verifique suas credenciais Cloud Labs.")
            return

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for lf in log_files:
        key = f"secops/logs_brutos/{ts}_{lf.name}"
        s3.upload_file(str(lf), bucket, key)
    s3.upload_file(str(json_path), bucket, f"secops/analise_gemini/{ts}_analise_gemini.json")
    s3.upload_file(str(json_path), bucket, "secops/analise_gemini/latest_analise_gemini.json")
    s3.upload_file(str(md_path), bucket, f"secops/relatorios/{ts}_relatorio_secops.md")
    print(f"[OK] Logs e analise Gemini enviados para s3://{bucket}/secops/")


def write_to_influxdb(analysis: dict):
    token = os.environ.get("INFLUX_TOKEN", "pick-and-place-local-dev-token")
    url = os.environ.get("INFLUX_URL", "http://127.0.0.1:8086")
    org = os.environ.get("INFLUX_ORG", "projeto-iot")
    bucket = os.environ.get("INFLUX_BUCKET", "sensores")

    now = datetime.now(timezone.utc)
    achados = analysis.get("achados", [])
    sev_counts = {"CRITICO": 0, "ALTO": 0, "MEDIO": 0, "BAIXO": 0}
    for a in achados:
        sev = str(a.get("severidade", "MEDIO")).upper()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    points = [
        Point("secops_gemini_summary")
        .tag("risco_geral", str(analysis.get("risco_geral", "ALTO")))
        .field("score_risco", int(analysis.get("score_risco", 0)))
        .field("total_achados", len(achados))
        .field("criticos", sev_counts["CRITICO"])
        .field("altos", sev_counts["ALTO"])
        .field("medios", sev_counts["MEDIO"])
        .field("baixos", sev_counts["BAIXO"])
        .field("resumo", str(analysis.get("resumo_executivo", ""))[:500])
        .time(now, WritePrecision.S)
    ]

    for a in achados:
        points.append(
            Point("secops_gemini_findings")
            .tag("id", str(a.get("id", "SEC-00")))
            .tag("ferramenta", str(a.get("ferramenta", "Desconhecida")))
            .tag("severidade", str(a.get("severidade", "MEDIO")).upper())
            .tag("alvo", str(a.get("alvo", "localhost")))
            .field("cvss", float(a.get("cvss_estimado", 0.0)))
            .field("vulnerabilidade", str(a.get("vulnerabilidade", "")))
            .field("recomendacao", str(a.get("recomendacao_correcao", "")))
            .field("falso_positivo", 1 if a.get("falso_positivo") else 0)
            .time(now, WritePrecision.S)
        )

    with InfluxDBClient(url=url, token=token, org=org) as client:
        client.write_api(write_options=SYNCHRONOUS).write(bucket=bucket, org=org, record=points)
    print(f"[OK] {len(points)} registros gravados no InfluxDB ({bucket}) para o Grafana!")


if __name__ == "__main__":
    load_dotenv()
    print("[0/4] Iniciando InfluxDB e Grafana...")
    ensure_dashboard_services()
    print("[1/4] Lendo logs de seguranca...")
    log_files, logs_text = read_all_logs()
    print("[2/4] Enviando logs para analise do Gemini...")
    analysis = analyze_with_gemini(logs_text)
    print("[3/4] Salvando resultados locais e enviando para o AWS S3...")
    json_path, md_path = save_local_outputs(analysis)
    upload_to_s3(log_files, json_path, md_path)
    print("[4/4] Gravando metricas no InfluxDB...")
    write_to_influxdb(analysis)
    open_dashboard()
    print("\nPipeline Offensive AI concluido com sucesso!")
