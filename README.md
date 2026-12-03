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
com `docker compose exec`. Os dados de cada identidade são gravados em
`volumes/dados_<usuario>/` e o cofre é protegido por senha (perguntada
interativamente, ou via variável `SENHA_<USUARIO>`). **Atenção:** essas pastas
separadas não representam isolamento de segurança entre usuários: a CLI atual
roda em um único contêiner que consegue acessar os diretórios compartilhados.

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



## 7. Justificativas criptográficas (Etapa 5)

- **X25519 efêmera por mensagem:** cada envio gera um novo par efêmero. Assim, mensagens iguais não reutilizam o mesmo segredo de sessão e o comprometimento de um segredo efêmero não revela automaticamente outras mensagens.
- **Cabeçalho como AAD:** os campos de roteamento e contexto (`de`, `para`, identificador, instante, chave efêmera e sal) precisam continuar visíveis para o servidor encaminhar o envelope, mas precisam ser autenticados. O AES-GCM recebe a serialização canônica do cabeçalho como AAD; qualquer alteração causa falha de autenticação.
- **Assinatura do texto cifrado:** a assinatura Ed25519 cobre `cabeçalho || nonce || cifrado`. Isso autentica exatamente o envelope transmitido e armazenado, inclusive os metadados autenticados e o conteúdo cifrado, sem exigir que o servidor conheça o texto claro.
- **Remetente e destinatário no `info` da HKDF:** o contexto `mensageiro-v1|remetente|destinatário` vincula a chave derivada à direção e às identidades da conversa. Isso reduz o risco de reutilização indevida de uma chave em contextos diferentes.

## 8. Segurança do repositório e limites da entrega

O arquivo `.env` não deve ser versionado. Comece por `cp .env.example .env` e substitua os valores de exemplo por senhas fortes. Não envie ao Git certificados privados, chaves, cofres, mensagens ou dados gerados em `volumes/`. O `.gitignore` já exclui esses itens.

**Importante:** o protótipo atual ainda utiliza um contêiner CLI compartilhado e volumes comuns para facilitar a execução dos cenários de ataque. Isso não equivale ao isolamento forte de Alice, Bruno e Eva em contêineres independentes exigido pela arquitetura de segurança. Também é necessário validar a integração Docker/mTLS no ambiente de execução e demonstrar todos os cenários no vídeo. Portanto, não apresente esta versão como uma implementação integralmente auditada ou como prova de isolamento entre usuários.

O script `./testar.sh` executa verificações básicas de sintaxe e conectividade HTTPS. Ele não substitui a suíte completa da Etapa 8 descrita no enunciado: os dez cenários de ataque e os fluxos Alice→Bruno e Bruno→Alice ainda devem ser executados e registrados.
