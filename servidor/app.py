import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Servidor Mensageiro Seguro")

DATA_DIR = Path(os.getenv("SERVIDOR_DIR", "/volumes/servidor"))
CHAVES_DIR = DATA_DIR / "chaves"
MENSAGENS_DIR = DATA_DIR / "mensagens"

CHAVES_DIR.mkdir(parents=True, exist_ok=True)
MENSAGENS_DIR.mkdir(parents=True, exist_ok=True)


# --- Modelos exatos enviados por cliente/cripto.py ---
class PacoteChaves(BaseModel):
    identificador: str
    ed25519_pub: str
    x25519_pub: str
    certificado_pem: str
    publicado_em: str
    vinculo_cert_ed25519: str
    assinatura_pacote: str


class Envelope(BaseModel):
    cabecalho: Dict[str, Any]
    nonce: str
    cifrado: str
    assinatura: str


# --- Autenticação mTLS via cabeçalhos do Proxy (Nginx) ---
def extrair_cn(dn: Optional[str]) -> Optional[str]:
    if not dn:
        return None
    # Suporta RFC2253 ("CN=alice,O=Rede Cerrado Saude") e legado ("/CN=alice/O=...")
    match = re.search(r"(?:^|,|/)\s*CN\s*=\s*([^,/]+)", dn)
    return match.group(1).strip() if match else None


def autenticar_cliente(
    ssl_verify: Optional[str],
    ssl_dn: Optional[str],
) -> str:
    if ssl_verify != "SUCCESS":
        raise HTTPException(
            status_code=401,
            detail="Autenticacao mTLS falhou ou certificado ausente.",
        )
    cn = extrair_cn(ssl_dn)
    if not cn:
        raise HTTPException(
            status_code=401,
            detail="Nao foi possivel identificar o CN no certificado do cliente.",
        )
    return cn


def sanitizar_nome_arquivo(valor: str) -> str:
    # Evita path traversal caso o id em Base64 contenha '/'
    return re.sub(r"[^A-Za-z0-9_.-]", "_", valor)


# --- Healthcheck ---
@app.get("/health")
def health():
    return {"status": "ok"}


# --- Diretório de Chaves Públicas (Etapa 4) ---
@app.post("/chaves")
def publicar_chaves(
    pacote: PacoteChaves,
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
):
    usuario_auth = autenticar_cliente(x_ssl_client_verify, x_ssl_client_s_dn)

    if usuario_auth != pacote.identificador:
        raise HTTPException(
            status_code=403,
            detail="Proibido publicar chaves em nome de outro usuario.",
        )

    arquivo = CHAVES_DIR / f"{sanitizar_nome_arquivo(pacote.identificador)}.json"
    arquivo.write_text(
        json.dumps(pacote.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return {"mensagem": f"Pacote de chaves de '{pacote.identificador}' publicado."}


@app.get("/chaves/{identificador}")
def obter_chaves(
    identificador: str,
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
):
    autenticar_cliente(x_ssl_client_verify, x_ssl_client_s_dn)

    arquivo = CHAVES_DIR / f"{sanitizar_nome_arquivo(identificador)}.json"
    if not arquivo.exists():
        raise HTTPException(status_code=404, detail="Usuario nao encontrado no diretorio.")

    return json.loads(arquivo.read_text(encoding="utf-8"))


@app.get("/chaves")
def listar_chaves(
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
):
    autenticar_cliente(x_ssl_client_verify, x_ssl_client_s_dn)
    usuarios = [p.stem for p in CHAVES_DIR.glob("*.json")]
    return {"usuarios": sorted(usuarios)}


# --- Armazenamento e Entrega de Envelopes (Etapas 5 e 6) ---
@app.post("/mensagens")
def enviar_mensagem(
    envelope: Envelope,
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
):
    usuario_auth = autenticar_cliente(x_ssl_client_verify, x_ssl_client_s_dn)

    remetente = envelope.cabecalho.get("de")
    destinatario = envelope.cabecalho.get("para")
    msg_id = envelope.cabecalho.get("id")

    if not remetente or not destinatario or not msg_id:
        raise HTTPException(status_code=400, detail="Cabecalho do envelope incompleto.")

    if usuario_auth != remetente:
        raise HTTPException(
            status_code=403,
            detail="Remetente do cabecalho nao coincide com o certificado mTLS.",
        )

    caixa_dest = MENSAGENS_DIR / sanitizar_nome_arquivo(destinatario)
    caixa_dest.mkdir(parents=True, exist_ok=True)

    nome_arq = sanitizar_nome_arquivo(msg_id)
    arquivo_env = caixa_dest / f"{nome_arq}.json"
    arquivo_env.write_text(
        json.dumps(envelope.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return {"mensagem": "Envelope armazenado.", "id": msg_id}


@app.get("/mensagens")
def receber_mensagens(
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
) -> List[Dict[str, Any]]:
    usuario_auth = autenticar_cliente(x_ssl_client_verify, x_ssl_client_s_dn)

    caixa = MENSAGENS_DIR / sanitizar_nome_arquivo(usuario_auth)
    if not caixa.exists():
        return []

    envelopes: List[Dict[str, Any]] = []
    for arq in sorted(caixa.glob("*.json")):
        envelopes.append(json.loads(arq.read_text(encoding="utf-8")))

    return envelopes


@app.delete("/mensagens/{msg_id:path}")
def confirmar_recebimento(
    msg_id: str,
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
):
    usuario_auth = autenticar_cliente(x_ssl_client_verify, x_ssl_client_s_dn)

    nome_arq = sanitizar_nome_arquivo(msg_id)
    arquivo_env = MENSAGENS_DIR / sanitizar_nome_arquivo(usuario_auth) / f"{nome_arq}.json"
    if not arquivo_env.exists():
        raise HTTPException(status_code=404, detail="Envelope nao encontrado.")

    arquivo_env.unlink()
    return {"mensagem": "Envelope removido apos confirmacao."}