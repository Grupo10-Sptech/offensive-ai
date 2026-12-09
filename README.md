# Offensive AI - SecOps

Pipeline local para coletar verificacoes de seguranca, analisar os resultados com Gemini e publicar metricas no Grafana.

## Requisitos

- Docker Desktop iniciado
- Python 3.12 ou 3.14
- Uma chave valida da Gemini API

## Configuracao

1. Instale as dependencias:

   ```powershell
   py -m pip install -r requirements.txt
   ```

2. Crie o arquivo `.env` a partir de `.env.example` e preencha pelo menos `GEMINI_API_KEY`. O modelo padrão pode ser alterado pela variável `GEMINI_MODEL`.

3. Execute o pipeline:

   ```powershell
   py 1_coletar_ataques.py
   py 2_gemini_offensive_ai.py
   ```

O script inicia automaticamente o InfluxDB e o Grafana com Docker Compose, salva os relatórios em `output/` e abre o painel em `http://127.0.0.1:3000/d/vibradata-secops-gemini/painel-secops-offensive-ai-gemini`.
