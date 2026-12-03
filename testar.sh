#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

if ! docker compose ps --status running --services | grep -qx cliente; then
  echo "ERRO: suba os containers primeiro com: docker compose up -d --build" >&2
  exit 1
fi

echo "[1/2] Verificando sintaxe dos módulos Python..."
docker compose exec -T cliente python -m py_compile cripto.py mensageiro.py
echo "OK - sintaxe Python"

echo "[2/2] Verificando disponibilidade da API pelo proxy..."
docker compose exec -T cliente python - <<'PY'
import os, requests
from pathlib import Path
base = os.environ.get('AC_DIR', '/volumes/ac')
ca = str(Path(base) / 'raiz.pem')
r = requests.get('https://mensageiro.lab:8443/health', verify=ca, timeout=10)
r.raise_for_status()
assert r.json().get('status') == 'ok'
print('OK - proxy HTTPS/TLS e API acessíveis')
PY

echo "ATENÇÃO: estes testes são verificações básicas de integração. Execute também os cenários de ataque documentados no README e grave o vídeo exigido no enunciado."
