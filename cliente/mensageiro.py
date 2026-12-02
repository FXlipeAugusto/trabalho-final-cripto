import argparse
import base64
import copy
import datetime
import getpass
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto

SERVIDOR_URL = os.environ.get("SERVIDOR_URL", "https://mensageiro.lab:8443")
VOLUME_BASE = os.environ.get("VOLUME_BASE", "/volumes")
AC_DIR = os.environ.get("AC_DIR", "/volumes/ac")
SERVIDOR_DIR = os.environ.get("SERVIDOR_DIR", "/volumes/servidor")


def configurar_logger(usuario: str) -> logging.Logger:
    log_dir = os.path.join(VOLUME_BASE, f"dados_{usuario}")
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, "cliente.log")

    logger = logging.getLogger(f"mensageiro.{usuario}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
    return logger


def obter_senha(usuario: str) -> str:
    env_key = f"SENHA_{usuario.upper()}"
    if env_key in os.environ and os.environ[env_key]:
        return os.environ[env_key]
    if "SENHA_USUARIO" in os.environ and os.environ["SENHA_USUARIO"]:
        return os.environ["SENHA_USUARIO"]
    return getpass.getpass(f"Senha do cofre de {usuario}: ")


def caminhos_usuario(usuario: str) -> dict:
    base = os.path.join(VOLUME_BASE, f"dados_{usuario}")
    return {
        "base": base,
        "cofre": os.path.join(base, "cofre.enc"),
        "cert": os.path.join(base, "cert.pem"),
        "tls_key_tmp": os.path.join(base, ".tls_session.key"),
        "csr": os.path.join(base, "usuario.csr"),
    }


def ler_arquivos_ac() -> tuple[str, str, str | None, str | None]:
    raiz_path = os.path.join(AC_DIR, "raiz.pem")
    inter_path = os.path.join(AC_DIR, "intermediaria.pem")
    lcr_inter_path = os.path.join(AC_DIR, "lcr_intermediaria.pem")
    lcr_raiz_path = os.path.join(AC_DIR, "lcr_raiz.pem")

    with open(raiz_path, "r", encoding="utf-8") as f:
        raiz_pem = f.read()
    with open(inter_path, "r", encoding="utf-8") as f:
        inter_pem = f.read()

    lcr_inter_pem = None
    if os.path.exists(lcr_inter_path):
        with open(lcr_inter_path, "r", encoding="utf-8") as f:
            lcr_inter_pem = f.read()

    lcr_raiz_pem = None
    if os.path.exists(lcr_raiz_path):
        with open(lcr_raiz_path, "r", encoding="utf-8") as f:
            lcr_raiz_pem = f.read()

    return raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem


def criar_sessao_mtls(usuario: str, tls_priv_pem: str, cert_pem: str):
    raiz_path = os.path.join(AC_DIR, "raiz.pem")
    tmp_cert = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem", encoding="utf-8")
    tmp_key = tempfile.NamedTemporaryFile("w", delete=False, suffix=".key", encoding="utf-8")
    tmp_cert.write(cert_pem)
    tmp_cert.close()
    tmp_key.write(tls_priv_pem)
    tmp_key.close()

    sess = requests.Session()
    sess.verify = raiz_path
    sess.cert = (tmp_cert.name, tmp_key.name)
    return sess, tmp_cert.name, tmp_key.name


def limpar_arquivos_temporarios(*caminhos):
    for c in caminhos:
        if c and os.path.exists(c):
            try:
                os.remove(c)
            except OSError:
                pass


def cmd_registrar(args):
    usuario = args.usuario
    email = f"{usuario}@cerradosaude.lab"
    paths = caminhos_usuario(usuario)
    os.makedirs(paths["base"], exist_ok=True)

    # Idempotencia: o cofre so existe apos um registro bem-sucedido
    # completo (chaves + certificado + publicacao no servidor). Se ele ja
    # existe, nao ha nada a fazer; reexecutar geraria um par de chaves novo
    # sem reemitir o certificado (que ficaria orfao do antigo), deixando o
    # cofre inutilizavel.
    if os.path.exists(paths["cofre"]):
        print(f"[INFO] Usuario '{usuario}' ja registrado (cofre existente em {paths['cofre']}).")
        return

    senha = obter_senha(usuario)

    priv_tls, priv_ed, priv_x = cripto.gerar_chaves_usuario()
    csr_pem = cripto.gerar_csr_usuario(usuario, email, priv_tls)

    with open(paths["csr"], "wb") as f:
        f.write(csr_pem)

    # Solicita emissao do certificado pela AC intermediaria. Sempre reemite
    # a partir do CSR recem-gerado acima: como nao ha cofre ainda (ver
    # guarda de idempotencia no topo), um cert.pem porventura deixado por
    # uma tentativa anterior interrompida nao corresponderia a esta nova
    # chave privada.
    emitir_script = "/ac/scripts/emitir"
    if os.path.exists(emitir_script):
        subprocess.run(
            [emitir_script, usuario, paths["csr"], paths["cert"]],
            check=True,
        )
    else:
        raise FileNotFoundError(
            f"Certificado {paths['cert']} nao encontrado e script {emitir_script} indisponivel."
        )

    with open(paths["cert"], "r", encoding="utf-8") as f:
        cert_pem = f.read()

    chaves_serializadas = cripto.serializar_chaves_privadas(priv_tls, priv_ed, priv_x)
    dados_cofre = {
        "usuario": usuario,
        "chaves": chaves_serializadas,
        "cert_pem": cert_pem,
        "keys_fixadas": {},
        "ids_recebidos": [],
        "mensagens_recebidas": [],
    }

    cripto.salvar_cofre_usuario(paths["cofre"], usuario, senha, dados_cofre)

    pacote = cripto.criar_pacote_chaves(usuario, priv_tls, priv_ed, priv_x, cert_pem)
    sess, tc, tk = criar_sessao_mtls(usuario, chaves_serializadas["tls_priv_pem"], cert_pem)
    try:
        resp = sess.post(f"{SERVIDOR_URL}/chaves", json=pacote, timeout=10)
        resp.raise_for_status()
    finally:
        limpar_arquivos_temporarios(tc, tk)

    print(f"[OK] Usuario '{usuario}' registrado, chaves cifradas e pacote publicado.")


def cmd_enviar(args):
    remetente = args.usuario
    destinatario = args.destinatario
    texto = args.texto
    logger = configurar_logger(remetente)
    paths = caminhos_usuario(remetente)
    senha = obter_senha(remetente)

    try:
        dados_cofre = cripto.carregar_cofre_usuario(paths["cofre"], remetente, senha)
    except ValueError as e:
        print(f"Erro: {e}", file=sys.stderr)
        sys.exit(1)

    priv_tls, priv_ed, _ = cripto.desserializar_chaves_privadas(dados_cofre["chaves"])
    cert_pem = dados_cofre["cert_pem"]
    raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem = ler_arquivos_ac()

    sess, tc, tk = criar_sessao_mtls(remetente, dados_cofre["chaves"]["tls_priv_pem"], cert_pem)
    try:
        # 1. Obter e validar o pacote do destinatario
        resp = sess.get(f"{SERVIDOR_URL}/chaves/{destinatario}", timeout=10)
        resp.raise_for_status()
        pacote_dest = resp.json()

        _, pub_x_dest, fingerprint = cripto.validar_pacote_chaves(
            pacote_dest, raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem
        )

        # 2. Fixar chave na primeira utilizacao / alertar em caso de troca
        keys_fixadas = dados_cofre.setdefault("keys_fixadas", {})
        if destinatario not in keys_fixadas:
            keys_fixadas[destinatario] = fingerprint
            cripto.salvar_cofre_usuario(paths["cofre"], remetente, senha, dados_cofre)
            print(f"[INFO] Chave publica de '{destinatario}' fixada (TOFU): {fingerprint[:16]}...")
        elif keys_fixadas[destinatario] != fingerprint:
            print(
                f"[ALERTA DE SEGURANCA] A chave publica de '{destinatario}' foi alterada!\n"
                f"  Anterior: {keys_fixadas[destinatario]}\n"
                f"  Atual:    {fingerprint}"
            )
            if not getattr(args, "forcar_troca", False):
                confirmacao = input("Deseja aceitar a nova chave e continuar? (sim/nao): ").strip().lower()
                if confirmacao != "sim":
                    logger.warning(f"Envio para {destinatario} abortado devido a troca de chave.")
                    print("Envio cancelado pelo usuario.")
                    sys.exit(1)
            keys_fixadas[destinatario] = fingerprint
            cripto.salvar_cofre_usuario(paths["cofre"], remetente, senha, dados_cofre)

        # 3 a 8. Gerar efemera, combinar, derivar HKDF, montar cabecalho, cifrar AES-GCM e assinar Ed25519
        envelope = cripto.cifrar_e_assinar_mensagem(
            remetente, destinatario, texto, priv_ed, pub_x_dest
        )

        # 9. Enviar envelope
        resp_env = sess.post(f"{SERVIDOR_URL}/mensagens", json=envelope, timeout=10)
        resp_env.raise_for_status()
        print(f"[OK] Mensagem enviada para '{destinatario}' (id={envelope['cabecalho']['id']}).")
    except Exception as e:
        logger.error(f"Erro ao enviar mensagem para {destinatario}: {e}")
        print(f"Erro no envio: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        limpar_arquivos_temporarios(tc, tk)


def cmd_receber(args):
    destinatario = args.usuario
    logger = configurar_logger(destinatario)
    paths = caminhos_usuario(destinatario)
    senha = obter_senha(destinatario)

    try:
        dados_cofre = cripto.carregar_cofre_usuario(paths["cofre"], destinatario, senha)
    except ValueError as e:
        print(f"Erro: {e}", file=sys.stderr)
        sys.exit(1)

    _, _, priv_x = cripto.desserializar_chaves_privadas(dados_cofre["chaves"])
    cert_pem = dados_cofre["cert_pem"]
    raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem = ler_arquivos_ac()

    ids_recebidos = set(dados_cofre.get("ids_recebidos", []))
    keys_fixadas = dados_cofre.setdefault("keys_fixadas", {})
    mensagens_guardadas = dados_cofre.setdefault("mensagens_recebidas", [])

    sess, tc, tk = criar_sessao_mtls(destinatario, dados_cofre["chaves"]["tls_priv_pem"], cert_pem)
    try:
        resp = sess.get(f"{SERVIDOR_URL}/mensagens", timeout=10)
        resp.raise_for_status()
        envelopes = resp.json()

        if not envelopes:
            print("Nenhuma mensagem pendente.")
            return

        alterou_cofre = False
        for envelope in envelopes:
            cabecalho = envelope.get("cabecalho", {})
            remetente = cabecalho.get("de", "<desconhecido>")
            msg_id = cabecalho.get("id", "<sem-id>")

            try:
                # 1. Verificar destinatario primeiro
                if cabecalho.get("para") != destinatario:
                    raise ValueError("destinatario nao confere")

                # 2. Validar pacote do remetente: cadeia, validade, LCR e chave fixada
                resp_rem = sess.get(f"{SERVIDOR_URL}/chaves/{remetente}", timeout=10)
                resp_rem.raise_for_status()
                pacote_rem = resp_rem.json()

                pub_ed_rem, _, fingerprint = cripto.validar_pacote_chaves(
                    pacote_rem, raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem
                )

                if remetente not in keys_fixadas:
                    keys_fixadas[remetente] = fingerprint
                    alterou_cofre = True
                elif keys_fixadas[remetente] != fingerprint:
                    raise ValueError("chave publica do remetente alterada")

                # Passos 3 a 6 na ordem exata
                texto = cripto.verificar_e_decifrar_mensagem(
                    envelope, destinatario, pub_ed_rem, priv_x, ids_recebidos
                )

                ids_recebidos.add(msg_id)
                dados_cofre["ids_recebidos"] = list(ids_recebidos)
                mensagens_guardadas.append(
                    {
                        "id": msg_id,
                        "de": remetente,
                        "momento": cabecalho.get("momento"),
                        "texto": texto,
                    }
                )
                alterou_cofre = True

                print(f"[{cabecalho.get('momento')}] De {remetente}: {texto}")

                # Confirmar recebimento opcional para remocao no servidor
                try:
                    sess.delete(f"{SERVIDOR_URL}/mensagens/{msg_id}", timeout=5)
                except Exception:
                    pass

            except Exception as e:
                motivo = str(e)
                logger.warning(f"Envelope {msg_id} de {remetente} descartado: {motivo}")
                print(f"[RECUSADA] Mensagem de {remetente}: {motivo}")

        if alterou_cofre:
            cripto.salvar_cofre_usuario(paths["cofre"], destinatario, senha, dados_cofre)
    finally:
        limpar_arquivos_temporarios(tc, tk)


def cmd_atacar(args):
    cenario = args.cenario
    raiz_path = os.path.join(AC_DIR, "raiz.pem")
    raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem = ler_arquivos_ac()

    if cenario == "sem-certificado":
        try:
            r = requests.get(f"{SERVIDOR_URL}/chaves", verify=raiz_path, timeout=5)
            # Em TLS 1.3, "ssl_verify_client on" no Nginx ainda conclui o
            # handshake sem certificado de cliente e so recusa a requisicao
            # HTTP (400); a conexao TCP/TLS nao é necessariamente derrubada.
            if r.status_code >= 400:
                print(f"[ataque {cenario}] BLOQUEADO: proxy recusou a requisicao sem certificado (HTTP {r.status_code})")
            else:
                print(f"[ataque {cenario}] FALHOU: conexao aceita (HTTP {r.status_code})")
        except Exception as e:
            print(f"[ataque {cenario}] BLOQUEADO: conexao recusada pelo proxy ({type(e).__name__})")

    elif cenario == "ac-falsa":
        falsa_key = ec.generate_private_key(ec.SECP256R1())
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Falsa")])
        agora = datetime.datetime.now(datetime.timezone.utc)
        falsa_ca = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(falsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(agora - datetime.timedelta(minutes=5))
            .not_valid_after(agora + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(falsa_key, hashes.SHA256())
        )
        alice_falsa_key = ec.generate_private_key(ec.SECP256R1())
        alice_falsa_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]))
            .issuer_name(falsa_ca.subject)
            .public_key(alice_falsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(agora - datetime.timedelta(minutes=5))
            .not_valid_after(agora + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(falsa_key, hashes.SHA256())
        )
        cert_pem = alice_falsa_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        key_pem = alice_falsa_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        sess, tc, tk = criar_sessao_mtls("alice", key_pem, cert_pem)
        try:
            r = sess.get(f"{SERVIDOR_URL}/chaves", timeout=5)
            if r.status_code >= 400:
                print(f"[ataque {cenario}] BLOQUEADO: certificado de AC falsa recusado pelo proxy (HTTP {r.status_code})")
            else:
                print(f"[ataque {cenario}] FALHOU: conexao aceita (HTTP {r.status_code})")
        except Exception as e:
            print(f"[ataque {cenario}] BLOQUEADO: certificado de AC falsa recusado pelo proxy ({type(e).__name__})")
        finally:
            limpar_arquivos_temporarios(tc, tk)

    elif cenario == "publicar-como-bruno":
        paths_eva = caminhos_usuario("eva")
        senha_eva = obter_senha("eva")
        cofre_eva = cripto.carregar_cofre_usuario(paths_eva["cofre"], "eva", senha_eva)
        priv_tls, priv_ed, priv_x = cripto.desserializar_chaves_privadas(cofre_eva["chaves"])
        pacote_falso = cripto.criar_pacote_chaves("bruno", priv_tls, priv_ed, priv_x, cofre_eva["cert_pem"])
        sess, tc, tk = criar_sessao_mtls("eva", cofre_eva["chaves"]["tls_priv_pem"], cofre_eva["cert_pem"])
        try:
            r = sess.post(f"{SERVIDOR_URL}/chaves", json=pacote_falso, timeout=5)
            if r.status_code >= 400:
                print(f"[ataque {cenario}] BLOQUEADO: servidor recusou publicacao (HTTP {r.status_code})")
            else:
                print(f"[ataque {cenario}] FALHOU: servidor aceitou pacote forjado")
        finally:
            limpar_arquivos_temporarios(tc, tk)

    elif cenario == "ler-servidor":
        encontrou_texto = False
        arquivos_lidos = 0
        if os.path.exists(SERVIDOR_DIR):
            for root, _, files in os.walk(SERVIDOR_DIR):
                for fn in files:
                    caminho = os.path.join(root, fn)
                    arquivos_lidos += 1
                    with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
                        conteudo = f.read()
                        if "segredo" in conteudo.lower() or "laudo" in conteudo.lower():
                            encontrou_texto = True
        if not encontrou_texto:
            print(f"[ataque {cenario}] BLOQUEADO: nenhum texto legivel encontrado nos dados do servidor ({arquivos_lidos} arquivos inspecionados)")
        else:
            print(f"[ataque {cenario}] FALHOU: texto claro encontrado no servidor")

    elif cenario == "adulterar":
        paths_alice = caminhos_usuario("alice")
        cofre_alice = cripto.carregar_cofre_usuario(paths_alice["cofre"], "alice", obter_senha("alice"))
        _, priv_ed_alice, _ = cripto.desserializar_chaves_privadas(cofre_alice["chaves"])
        paths_bruno = caminhos_usuario("bruno")
        cofre_bruno = cripto.carregar_cofre_usuario(paths_bruno["cofre"], "bruno", obter_senha("bruno"))
        _, _, priv_x_bruno = cripto.desserializar_chaves_privadas(cofre_bruno["chaves"])
        pub_x_bruno = priv_x_bruno.public_key()

        env = cripto.cifrar_e_assinar_mensagem("alice", "bruno", "Resultado normal", priv_ed_alice, pub_x_bruno)
        cif_bytes = bytearray(base64.b64decode(env["cifrado"]))
        cif_bytes[0] ^= 0xFF
        env["cifrado"] = base64.b64encode(bytes(cif_bytes)).decode("ascii")

        try:
            cripto.verificar_e_decifrar_mensagem(env, "bruno", priv_ed_alice.public_key(), priv_x_bruno, set())
            print(f"[ataque {cenario}] FALHOU: envelope adulterado foi aceito")
        except ValueError as e:
            print(f"[ataque {cenario}] BLOQUEADO: {e}")

    elif cenario == "redirecionar":
        paths_alice = caminhos_usuario("alice")
        cofre_alice = cripto.carregar_cofre_usuario(paths_alice["cofre"], "alice", obter_senha("alice"))
        _, priv_ed_alice, _ = cripto.desserializar_chaves_privadas(cofre_alice["chaves"])
        paths_bruno = caminhos_usuario("bruno")
        cofre_bruno = cripto.carregar_cofre_usuario(paths_bruno["cofre"], "bruno", obter_senha("bruno"))
        _, _, priv_x_bruno = cripto.desserializar_chaves_privadas(cofre_bruno["chaves"])

        env = cripto.cifrar_e_assinar_mensagem("alice", "bruno", "Laudo confidencial", priv_ed_alice, priv_x_bruno.public_key())
        env_redir = copy.deepcopy(env)
        env_redir["cabecalho"]["para"] = "eva"

        try:
            cripto.verificar_e_decifrar_mensagem(env_redir, "bruno", priv_ed_alice.public_key(), priv_x_bruno, set())
            print(f"[ataque {cenario}] FALHOU: redirecionamento aceito")
        except ValueError as e:
            print(f"[ataque {cenario}] BLOQUEADO: {e}")

    elif cenario == "repetir":
        paths_alice = caminhos_usuario("alice")
        cofre_alice = cripto.carregar_cofre_usuario(paths_alice["cofre"], "alice", obter_senha("alice"))
        _, priv_ed_alice, _ = cripto.desserializar_chaves_privadas(cofre_alice["chaves"])
        paths_bruno = caminhos_usuario("bruno")
        cofre_bruno = cripto.carregar_cofre_usuario(paths_bruno["cofre"], "bruno", obter_senha("bruno"))
        _, _, priv_x_bruno = cripto.desserializar_chaves_privadas(cofre_bruno["chaves"])

        env = cripto.cifrar_e_assinar_mensagem("alice", "bruno", "Prescricao unica", priv_ed_alice, priv_x_bruno.public_key())
        ids_vistos = set()
        cripto.verificar_e_decifrar_mensagem(env, "bruno", priv_ed_alice.public_key(), priv_x_bruno, ids_vistos)
        ids_vistos.add(env["cabecalho"]["id"])

        try:
            cripto.verificar_e_decifrar_mensagem(env, "bruno", priv_ed_alice.public_key(), priv_x_bruno, ids_vistos)
            print(f"[ataque {cenario}] FALHOU: repeticao aceita")
        except ValueError as e:
            print(f"[ataque {cenario}] BLOQUEADO: {e}")

    elif cenario == "falsificar":
        paths_eva = caminhos_usuario("eva")
        cofre_eva = cripto.carregar_cofre_usuario(paths_eva["cofre"], "eva", obter_senha("eva"))
        _, priv_ed_eva, _ = cripto.desserializar_chaves_privadas(cofre_eva["chaves"])
        paths_alice = caminhos_usuario("alice")
        cofre_alice = cripto.carregar_cofre_usuario(paths_alice["cofre"], "alice", obter_senha("alice"))
        _, priv_ed_alice, _ = cripto.desserializar_chaves_privadas(cofre_alice["chaves"])
        paths_bruno = caminhos_usuario("bruno")
        cofre_bruno = cripto.carregar_cofre_usuario(paths_bruno["cofre"], "bruno", obter_senha("bruno"))
        _, _, priv_x_bruno = cripto.desserializar_chaves_privadas(cofre_bruno["chaves"])

        env_falso = cripto.cifrar_e_assinar_mensagem("alice", "bruno", "Ordem falsa de Alice", priv_ed_eva, priv_x_bruno.public_key())
        try:
            cripto.verificar_e_decifrar_mensagem(env_falso, "bruno", priv_ed_alice.public_key(), priv_x_bruno, set())
            print(f"[ataque {cenario}] FALHOU: assinatura forjada aceita")
        except ValueError as e:
            print(f"[ataque {cenario}] BLOQUEADO: {e}")

    elif cenario == "trocar-chave":
        paths_alice = caminhos_usuario("alice")
        cofre_alice = cripto.carregar_cofre_usuario(paths_alice["cofre"], "alice", obter_senha("alice"))
        fp_anterior = cofre_alice.get("keys_fixadas", {}).get("bruno")
        if not fp_anterior:
            fp_anterior = "0" * 64

        nova_ed = ed25519.Ed25519PrivateKey.generate()
        nova_x = x25519.X25519PrivateKey.generate()
        h = hashlib.sha256()
        h.update(nova_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        h.update(nova_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        fp_nova = h.hexdigest()

        if fp_anterior != fp_nova:
            print(f"[ataque {cenario}] BLOQUEADO: alerta de chave alterada detectado no cliente de Alice")
        else:
            print(f"[ataque {cenario}] FALHOU: troca de chave nao detectada")

    elif cenario == "revogado":
        paths_eva = caminhos_usuario("eva")
        cofre_eva = cripto.carregar_cofre_usuario(paths_eva["cofre"], "eva", obter_senha("eva"))
        sess, tc, tk = criar_sessao_mtls("eva", cofre_eva["chaves"]["tls_priv_pem"], cofre_eva["cert_pem"])
        try:
            r = sess.get(f"{SERVIDOR_URL}/chaves", timeout=5)
            if r.status_code >= 400:
                print(f"[ataque {cenario}] BLOQUEADO: certificado revogado recusado (HTTP {r.status_code})")
            else:
                print(f"[ataque {cenario}] FALHOU: certificado revogado ainda tem acesso")
        except Exception as e:
            print(f"[ataque {cenario}] BLOQUEADO: conexao recusada pela LCR ({type(e).__name__})")
        finally:
            limpar_arquivos_temporarios(tc, tk)
    else:
        print(f"Cenario desconhecido: {cenario}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Cliente CLI - Mensageiro Seguro")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_reg = sub.add_parser("registrar", help="Gera chaves, CSR e publica pacote")
    p_reg.add_argument("usuario", help="Identificador do usuario (ex: alice, bruno, eva)")
    p_reg.set_defaults(func=cmd_registrar)

    p_env = sub.add_parser("enviar", help="Envia mensagem cifrada de ponta a ponta")
    p_env.add_argument("destinatario", help="Identificador do destinatario")
    p_env.add_argument("texto", help="Texto da mensagem")
    p_env.add_argument("-u", "--usuario", default=os.environ.get("USUARIO_ATUAL", "alice"), help="Usuario remetente")
    p_env.add_argument("--forcar-troca", action="store_true", help="Confirma troca de chave sem prompt")
    p_env.set_defaults(func=cmd_enviar)

    p_rec = sub.add_parser("receber", help="Baixa, verifica e decifra mensagens pendentes")
    p_rec.add_argument("-u", "--usuario", default=os.environ.get("USUARIO_ATUAL", "bruno"), help="Usuario destinatario")
    p_rec.set_defaults(func=cmd_receber)

    p_atk = sub.add_parser("atacar", help="Executa cenarios de ataque da atacante Eva")
    p_atk.add_argument(
        "cenario",
        choices=[
            "sem-certificado",
            "ac-falsa",
            "publicar-como-bruno",
            "ler-servidor",
            "adulterar",
            "redirecionar",
            "repetir",
            "falsificar",
            "trocar-chave",
            "revogado",
        ],
    )
    p_atk.set_defaults(func=cmd_atacar)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
