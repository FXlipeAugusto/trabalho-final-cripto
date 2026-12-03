# Build context = raiz do repositorio (ver docker-compose.yml), porque este
# Dockerfile tambem empacota os scripts da AC (ver COPY abaixo).
FROM python:3.12-slim

# `openssl` CLI + bash: mensageiro.py (comando "registrar") chama
# diretamente o script /ac/scripts/emitir como subprocesso local para obter
# o certificado do usuario junto da AC intermediaria.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl bash \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY cliente/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cliente/cripto.py cliente/mensageiro.py ./

# Copia somente os scripts/config da AC (nunca chaves privadas, que vivem no
# volume persistente volumes/ac/) para permitir que "registrar" acione
# /ac/scripts/emitir dentro do proprio container do cliente.
COPY ac/scripts/ /ac/scripts/
COPY ac/openssl/ /ac/openssl/
RUN sed -i 's/\r$//' /ac/scripts/* && chmod +x /ac/scripts/*

CMD ["sleep", "infinity"]
