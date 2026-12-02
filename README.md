# Mensageiro Seguro — Rede Cerrado Saúde

Sistema de mensageria ponta a ponta com autenticação mútua por certificado
(mTLS), autoridade certificadora própria (CA raiz + intermediária), cifragem
autenticada (X25519 + HKDF + AES-GCM) e assinatura de mensagens (Ed25519).

## 1. Arquitetura

```
cliente  --(mTLS, TLS 1.3)-->  proxy (Nginx, :8443)  --(HTTP interno)-->  servidor (FastAPI)
                                     |
                                     v
                              ac/ (CA raiz + intermediária)
```

- **`ac/`** — Autoridade Certificadora: CA raiz (offline/pouco usada) e CA
  intermediária (emite e revoga certificados do dia a dia). Scripts em
  `ac/scripts/`.
- **`servidor/`** — API (FastAPI) que guarda o diretório de chaves públicas
  dos usuários e as caixas de mensagens cifradas. Nunca vê texto claro nem
  chaves privadas.
- **`cliente/`** — CLI (`mensageiro.py` + `cripto.py`) usada por cada
  usuário para se registrar, enviar e receber mensagens, e para rodar os
  cenários de ataque simulados (atacante "Eva").
- **`proxy/`** — Nginx termina o TLS, exige certificado de cliente válido
  (mTLS) e repassa ao servidor o resultado da verificação em cabeçalhos
  `X-SSL-Client-*`.
- **`docker-compose.yml` / `volumes/`** — integração e persistência (ver
  `volumes/README.md` para o layout dos dados).

## 2. Pré-requisitos

- Docker e Docker Compose v2 (`docker compose version`).
- Nenhuma outra ferramenta precisa ser instalada no host: tudo roda dentro
  dos containers.

## 3. Instalação e subida dos containers

```bash
# 1. Clone o repositório e entre nele
git clone <url-do-repositorio>
cd trabalho-final-cripto

# 2. (Opcional) ajuste as senhas de laboratório em .env
#    MATRICULA, SENHA_AC_RAIZ, SENHA_AC_INTER
cat .env

# 3. Suba tudo
docker compose up -d --build
```

Na primeira subida, o container `ac` roda `ac/scripts/bootstrap`
automaticamente: cria a CA raiz, a CA intermediária e emite a identidade TLS
usada pelo proxy (`mensageiro.lab`). Isso é idempotente — rodar `up`
novamente não recria a PKI se ela já existir em `volumes/ac/`.

Acompanhe a subida:

```bash
docker compose logs -f ac       # bootstrap da PKI
docker compose ps               # "ac" deve ficar "healthy" antes de proxy/cliente iniciarem
```

Quando `ac` estiver `healthy`, `proxy` e `cliente` já podem ser usados.

## 4. Como testar o sistema

Todos os comandos abaixo são executados **dentro do container `cliente`**
com `docker compose exec`. Cada identidade (`alice`, `bruno`, `eva`, ...) é
isolada em `volumes/dados_<usuario>/` e protegida por uma senha de cofre
local (perguntada interativamente, ou via variável `SENHA_<USUARIO>`).

### 4.1 Registrar usuários

```bash
docker compose exec cliente python mensageiro.py registrar alice
docker compose exec cliente python mensageiro.py registrar bruno
docker compose exec cliente python mensageiro.py registrar eva
```

Cada `registrar` gera as chaves do usuário (TLS/ECDSA, Ed25519, X25519),
solicita um certificado à AC intermediária, cifra tudo num cofre local
(Scrypt + AES-GCM) e publica o pacote de chaves públicas no diretório do
servidor — tudo autenticado por mTLS.

### 4.2 Enviar e receber mensagens

```bash
docker compose exec cliente python mensageiro.py enviar -u alice bruno "Ola Bruno, tudo bem?"
docker compose exec cliente python mensageiro.py receber -u bruno
```

No primeiro envio para um destinatário novo, a chave pública dele é
"fixada" (TOFU — *trust on first use*); se ela mudar depois, o cliente
alerta antes de continuar.

### 4.3 Revogar um certificado

```bash
# descubra o numero de serie do certificado (em hexadecimal)
docker compose exec cliente openssl x509 -in /volumes/dados_eva/cert.pem -noout -serial

docker compose exec ac /ac/scripts/revogar <serial>

# a LCR (CRL) e atualizada automaticamente; recarregue o Nginx para que
# ele releia o arquivo de LCR:
docker compose exec proxy nginx -s reload
```

Depois disso, qualquer tentativa de `eva` de falar com o servidor é
recusada pelo proxy (certificado revogado).

### 4.4 Cenários de ataque simulados

A CLI inclui uma suíte de ataques que demonstram as defesas do sistema
(todos devem terminar com `BLOQUEADO`):

```bash
for cenario in sem-certificado ac-falsa publicar-como-bruno ler-servidor \
               adulterar redirecionar repetir falsificar trocar-chave revogado; do
  echo "== $cenario =="
  docker compose exec cliente python mensageiro.py atacar "$cenario"
done
```

| Cenário | O que testa |
|---|---|
| `sem-certificado` | Acesso ao servidor sem certificado de cliente |
| `ac-falsa` | Certificado emitido por uma CA não confiável |
| `publicar-como-bruno` | Usuário autenticado tentando publicar chaves em nome de outro |
| `ler-servidor` | Confidencialidade dos dados em repouso no servidor (texto claro não deve existir) |
| `adulterar` | Integridade do envelope cifrado (AES-GCM detecta adulteração) |
| `redirecionar` | Reaproveitar um envelope mudando o destinatário |
| `repetir` | Replay de uma mensagem já recebida |
| `falsificar` | Forjar a assinatura Ed25519 do remetente |
| `trocar-chave` | Detecção de troca de chave pública (pinning / TOFU) |
| `revogado` | Acesso de um certificado já revogado |

Execute `revogado` **depois** de revogar um usuário (seção 4.3) usando o
mesmo usuário que você revogou.

## 5. Resetar o ambiente

```bash
docker compose down
rm -rf volumes/ac/* volumes/servidor/* volumes/dados_*
docker compose up -d --build
```

Isso apaga toda a PKI, certificados, cofres e mensagens e recomeça do zero
(os `.gitkeep` de `volumes/ac` e `volumes/servidor` preservam a estrutura
de pastas no Git — veja `volumes/README.md`).

## 6. Variáveis de ambiente (`.env`)

| Variável | Usada por | Finalidade |
|---|---|---|
| `MATRICULA` | `ac` | Compõe o CN da CA Raiz |
| `SENHA_AC_RAIZ` | `ac` | Senha da chave privada da CA Raiz |
| `SENHA_AC_INTER` | `ac`, `cliente` | Senha da chave privada da CA Intermediária (o `cliente` também precisa dela porque o comando `registrar` aciona `/ac/scripts/emitir` localmente) |
| `SENHA_<USUARIO>` | `cliente` | Senha do cofre local de cada usuário (opcional; sem ela, é pedida interativamente) |

## 7. Notas de integração

Durante a integração dos quatro primeiros módulos, dois ajustes foram
necessários para que tudo funcionasse junto, sem alterar o comportamento
pretendido de nenhuma parte:

- O `Dockerfile` do `servidor/` sobe o Uvicorn na porta 5000, mas o
  `proxy/nginx.conf` já aponta para `servidor:8000`. Em vez de editar um
  dos dois, o `docker-compose.yml` sobrescreve o comando de subida do
  `servidor` para usar a porta 8000.
- Nada nas partes 1-4 gerava a identidade TLS que o Nginx exige
  (`servidor.key.pem` / `servidor.cert_fullchain.pem`). Foi adicionado
  `ac/scripts/criar_servidor` (emite essa identidade via AC intermediária)
  e `ac/scripts/bootstrap` (orquestra `criar_raiz` → `criar_intermediaria` →
  `criar_servidor` de forma idempotente), usado como entrypoint do
  container `ac`.

Também foram corrigidos, durante os testes de ponta a ponta desta
integração, três bugs pontuais em `cliente/mensageiro.py` que impediam o
sistema de funcionar ou relatavam resultados incorretos nos ataques
simulados: uma string multi-linha inválida no alerta de troca de chave, um
`import hashlib` ausente (quebrava o cenário `trocar-chave`), e o critério
de sucesso dos cenários `sem-certificado`/`ac-falsa` (em TLS 1.3 o Nginx
conclui o handshake e só recusa a requisição HTTP com 400, em vez de
derrubar a conexão — o script considerava isso uma falha de defesa quando
na verdade é o bloqueio funcionando).
