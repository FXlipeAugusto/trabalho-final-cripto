import base64
import datetime
import hashlib
import json
import os
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def gerar_chaves_usuario():
    priv_tls = ec.generate_private_key(ec.SECP256R1())
    priv_ed = ed25519.Ed25519PrivateKey.generate()
    priv_x = x25519.X25519PrivateKey.generate()
    return priv_tls, priv_ed, priv_x


def gerar_csr_usuario(usuario: str, email: str, priv_tls: ec.EllipticCurvePrivateKey) -> bytes:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, usuario),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Rede Cerrado Saude"),
                ]
            )
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(priv_tls, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def derivar_chave_scrypt(senha: str, sal: bytes) -> bytes:
    kdf = Scrypt(
        salt=sal,
        length=32,
        n=2**15,
        r=8,
        p=1,
    )
    return kdf.derive(senha.encode("utf-8"))


def salvar_cofre_usuario(caminho: str, usuario: str, senha: str, dados: dict) -> None:
    sal = os.urandom(16)
    nonce = os.urandom(12)
    chave = derivar_chave_scrypt(senha, sal)
    aesgcm = AESGCM(chave)

    plaintext = json.dumps(dados, ensure_ascii=False).encode("utf-8")
    aad = usuario.encode("utf-8")
    cifrado = aesgcm.encrypt(nonce, plaintext, aad)

    envelope_cofre = {
        "versao": 1,
        "sal": base64.b64encode(sal).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "cifrado": base64.b64encode(cifrado).decode("ascii"),
    }

    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(envelope_cofre, f, indent=2)


def carregar_cofre_usuario(caminho: str, usuario: str, senha: str) -> dict:
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            envelope_cofre = json.load(f)

        sal = base64.b64decode(envelope_cofre["sal"])
        nonce = base64.b64decode(envelope_cofre["nonce"])
        cifrado = base64.b64decode(envelope_cofre["cifrado"])

        chave = derivar_chave_scrypt(senha, sal)
        aesgcm = AESGCM(chave)
        aad = usuario.encode("utf-8")
        plaintext = aesgcm.decrypt(nonce, cifrado, aad)
        return json.loads(plaintext.decode("utf-8"))
    except Exception:
        raise ValueError("Falha ao desbloquear o cofre: senha incorreta ou dados indisponiveis.")


def serializar_chaves_privadas(priv_tls, priv_ed, priv_x) -> dict:
    return {
        "tls_priv_pem": priv_tls.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii"),
        "ed_priv_raw": base64.b64encode(
            priv_ed.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ).decode("ascii"),
        "x_priv_raw": base64.b64encode(
            priv_x.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ).decode("ascii"),
    }


def desserializar_chaves_privadas(dados: dict):
    priv_tls = serialization.load_pem_private_key(
        dados["tls_priv_pem"].encode("ascii"), password=None
    )
    priv_ed = ed25519.Ed25519PrivateKey.from_private_bytes(
        base64.b64decode(dados["ed_priv_raw"])
    )
    priv_x = x25519.X25519PrivateKey.from_private_bytes(
        base64.b64decode(dados["x_priv_raw"])
    )
    return priv_tls, priv_ed, priv_x


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def criar_pacote_chaves(
    usuario: str,
    priv_tls: ec.EllipticCurvePrivateKey,
    priv_ed: ed25519.Ed25519PrivateKey,
    priv_x: x25519.X25519PrivateKey,
    cert_pem: str,
) -> dict:
    pub_ed_bytes = priv_ed.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_x_bytes = priv_x.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    vinculo_dados = f"{usuario}|".encode("utf-8") + pub_ed_bytes
    assinatura_vinculo = priv_tls.sign(vinculo_dados, ec.ECDSA(hashes.SHA256()))

    corpo = {
        "identificador": usuario,
        "ed25519_pub": base64.b64encode(pub_ed_bytes).decode("ascii"),
        "x25519_pub": base64.b64encode(pub_x_bytes).decode("ascii"),
        "certificado_pem": cert_pem,
        "publicado_em": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "vinculo_cert_ed25519": base64.b64encode(assinatura_vinculo).decode("ascii"),
    }

    assinatura_pacote = priv_ed.sign(canonical_json(corpo))
    pacote = dict(corpo)
    pacote["assinatura_pacote"] = base64.b64encode(assinatura_pacote).decode("ascii")
    return pacote


def validar_certificado_cadeia(
    cert_pem: str,
    raiz_pem: str,
    inter_pem: str,
    lcr_inter_pem: str | None = None,
    lcr_raiz_pem: str | None = None,
    cn_esperado: str | None = None,
) -> x509.Certificate:
    agora = datetime.datetime.now(datetime.timezone.utc)
    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    raiz = x509.load_pem_x509_certificate(raiz_pem.encode("utf-8"))
    inter = x509.load_pem_x509_certificate(inter_pem.encode("utf-8"))

    for c in (raiz, inter, cert):
        if agora < c.not_valid_before_utc or agora > c.not_valid_after_utc:
            raise ValueError("Certificado fora do periodo de validade.")

    raiz.public_key().verify(
        raiz.signature,
        raiz.tbs_certificate_bytes,
        ec.ECDSA(raiz.signature_hash_algorithm),
    )
    raiz.public_key().verify(
        inter.signature,
        inter.tbs_certificate_bytes,
        ec.ECDSA(inter.signature_hash_algorithm),
    )
    inter.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        ec.ECDSA(cert.signature_hash_algorithm),
    )

    if inter.subject != cert.issuer or raiz.subject != inter.issuer:
        raise ValueError("Cadeia de emissores inconsistente.")

    if lcr_raiz_pem:
        lcr_raiz = x509.load_pem_x509_crl(lcr_raiz_pem.encode("utf-8"))
        lcr_raiz.is_signature_valid(raiz.public_key())
        if lcr_raiz.get_revoked_certificate_by_serial_number(inter.serial_number) is not None:
            raise ValueError("AC intermediaria revogada.")

    if lcr_inter_pem:
        lcr_inter = x509.load_pem_x509_crl(lcr_inter_pem.encode("utf-8"))
        if not lcr_inter.is_signature_valid(inter.public_key()):
            raise ValueError("Assinatura da LCR intermediaria invalida.")
        if lcr_inter.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise ValueError("Certificado do usuario revogado.")

    if cn_esperado:
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cns or cns[0].value != cn_esperado:
            raise ValueError("CN do certificado nao corresponde ao identificador.")

    return cert


def validar_pacote_chaves(
    pacote: dict,
    raiz_pem: str,
    inter_pem: str,
    lcr_inter_pem: str | None = None,
    lcr_raiz_pem: str | None = None,
) -> tuple[ed25519.Ed25519PublicKey, x25519.X25519PublicKey, str]:
    usuario = pacote["identificador"]
    cert_pem = pacote["certificado_pem"]
    cert = validar_certificado_cadeia(
        cert_pem, raiz_pem, inter_pem, lcr_inter_pem, lcr_raiz_pem, cn_esperado=usuario
    )

    pub_ed_bytes = base64.b64decode(pacote["ed25519_pub"])
    pub_x_bytes = base64.b64decode(pacote["x25519_pub"])
    assinatura_vinculo = base64.b64decode(pacote["vinculo_cert_ed25519"])
    assinatura_pacote = base64.b64decode(pacote["assinatura_pacote"])

    vinculo_dados = f"{usuario}|".encode("utf-8") + pub_ed_bytes
    cert.public_key().verify(assinatura_vinculo, vinculo_dados, ec.ECDSA(hashes.SHA256()))

    corpo = {k: v for k, v in pacote.items() if k != "assinatura_pacote"}
    pub_ed = ed25519.Ed25519PublicKey.from_public_bytes(pub_ed_bytes)
    pub_ed.verify(assinatura_pacote, canonical_json(corpo))

    pub_x = x25519.X25519PublicKey.from_public_bytes(pub_x_bytes)

    h = hashlib.sha256()
    h.update(pub_ed_bytes)
    h.update(pub_x_bytes)
    fingerprint = h.hexdigest()

    return pub_ed, pub_x, fingerprint


def derivar_chave_mensagem(
    segredo_compartilhado: bytes, sal: bytes, remetente: str, destinatario: str
) -> bytes:
    info = f"mensageiro-v1|{remetente}|{destinatario}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=sal,
        info=info,
    )
    return hkdf.derive(segredo_compartilhado)


def cifrar_e_assinar_mensagem(
    remetente: str,
    destinatario: str,
    texto_claro: str,
    priv_ed_remetente: ed25519.Ed25519PrivateKey,
    pub_x_destinatario: x25519.X25519PublicKey,
) -> dict:
    efemera_priv = x25519.X25519PrivateKey.generate()
    efemera_pub_bytes = efemera_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    segredo = bytearray(efemera_priv.exchange(pub_x_destinatario))
    sal = os.urandom(16)
    chave_msg = bytearray(derivar_chave_mensagem(bytes(segredo), sal, remetente, destinatario))

    for i in range(len(segredo)):
        segredo[i] = 0
    del efemera_priv

    cabecalho = {
        "versao": 1,
        "de": remetente,
        "para": destinatario,
        "id": base64.b64encode(os.urandom(16)).decode("ascii"),
        "momento": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "efemera_pub": base64.b64encode(efemera_pub_bytes).decode("ascii"),
        "sal": base64.b64encode(sal).decode("ascii"),
    }

    cabecalho_bytes = canonical_json(cabecalho)
    nonce = os.urandom(12)

    aesgcm = AESGCM(bytes(chave_msg))
    cifrado = aesgcm.encrypt(nonce, texto_claro.encode("utf-8"), cabecalho_bytes)

    for i in range(len(chave_msg)):
        chave_msg[i] = 0

    dados_assinar = cabecalho_bytes + nonce + cifrado
    assinatura = priv_ed_remetente.sign(dados_assinar)

    return {
        "cabecalho": cabecalho,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "cifrado": base64.b64encode(cifrado).decode("ascii"),
        "assinatura": base64.b64encode(assinatura).decode("ascii"),
    }


def verificar_e_decifrar_mensagem(
    envelope: dict,
    destinatario_esperado: str,
    pub_ed_remetente: ed25519.Ed25519PublicKey,
    priv_x_destinatario: x25519.X25519PrivateKey,
    ids_recebidos: set[str],
) -> str:
    cabecalho = envelope["cabecalho"]

    # 1. Destinatario do cabecalho e o proprio usuario
    if cabecalho.get("para") != destinatario_esperado:
        raise ValueError("destinatario nao confere")

    cabecalho_bytes = canonical_json(cabecalho)
    nonce = base64.b64decode(envelope["nonce"])
    cifrado = base64.b64decode(envelope["cifrado"])
    assinatura = base64.b64decode(envelope["assinatura"])

    # 3. Assinatura Ed25519 confere (antes da decifragem)
    try:
        pub_ed_remetente.verify(assinatura, cabecalho_bytes + nonce + cifrado)
    except InvalidSignature:
        raise ValueError("assinatura invalida")

    # 4. Carimbo de tempo dentro da janela aceitavel (5 min futuro, 7 dias passado)
    agora = datetime.datetime.now(datetime.timezone.utc)
    momento = datetime.datetime.fromisoformat(cabecalho["momento"])
    if momento.tzinfo is None:
        momento = momento.replace(tzinfo=datetime.timezone.utc)

    if momento > agora + datetime.timedelta(minutes=5):
        raise ValueError("carimbo de tempo no futuro")
    if momento < agora - datetime.timedelta(days=7):
        raise ValueError("mensagem expirada")

    # 5. Identificador ainda nao foi recebido
    msg_id = cabecalho["id"]
    if msg_id in ids_recebidos:
        raise ValueError("mensagem repetida")

    # 6. Decifragem AES-GCM com cabecalho como AAD
    efemera_pub = x25519.X25519PublicKey.from_public_bytes(
        base64.b64decode(cabecalho["efemera_pub"])
    )
    sal = base64.b64decode(cabecalho["sal"])
    remetente = cabecalho["de"]

    segredo = bytearray(priv_x_destinatario.exchange(efemera_pub))
    chave_msg = bytearray(
        derivar_chave_mensagem(bytes(segredo), sal, remetente, destinatario_esperado)
    )
    for i in range(len(segredo)):
        segredo[i] = 0

    try:
        aesgcm = AESGCM(bytes(chave_msg))
        plaintext_bytes = aesgcm.decrypt(nonce, cifrado, cabecalho_bytes)
    except InvalidTag:
        raise ValueError("falha de integridade na decifragem")
    finally:
        for i in range(len(chave_msg)):
            chave_msg[i] = 0

    return plaintext_bytes.decode("utf-8")
