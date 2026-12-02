# volumes/ — Persistência

Esta pasta é montada nos containers (via `docker-compose.yml`) e é o único
lugar onde o sistema guarda estado entre subidas (`docker compose up`) e
reinícios. Nada aqui é gerado em build; tudo é criado em tempo de execução
pelos próprios containers na primeira vez que rodam.

Cada serviço e cada usuário tem seu próprio diretório isolado:

```
volumes/
├── ac/                        # Dados da Autoridade Certificadora (container "ac")
│   ├── raiz/                  # Estado interno da CA Raiz (openssl ca: index.txt, serial, private/...)
│   ├── intermediaria/         # Estado interno da CA Intermediaria (idem)
│   ├── servidor_tls/          # Chave/CSR intermediários da identidade TLS do proxy
│   ├── raiz.pem                        # Certificado da CA Raiz
│   ├── intermediaria.pem               # Certificado da CA Intermediaria
│   ├── cadeia_ac.pem                   # intermediaria.pem + raiz.pem (trust store do mTLS)
│   ├── lcr_raiz.pem / lcr_intermediaria.pem / lcr_completa.pem   # LCRs (CRLs)
│   └── servidor.key.pem / servidor.cert.pem / servidor.cert_fullchain.pem  # Identidade TLS usada pelo Nginx (proxy/)
│
├── servidor/                  # Dados do backend (container "servidor")
│   ├── chaves/                # Um <usuario>.json por usuario (diretorio de chaves publicas)
│   └── mensagens/              # Uma pasta <destinatario>/ por usuario, com um <id>.json por envelope cifrado pendente
│
└── dados_<usuario>/           # Um diretorio por identidade de usuario (alice, bruno, eva, ...),
                                 # criado pelo cliente no "registrar <usuario>"
    ├── cofre.enc              # Cofre cifrado (Scrypt + AES-GCM) com as chaves privadas do usuario
    ├── cert.pem               # Certificado emitido pela AC Intermediaria
    ├── usuario.csr            # CSR gerada no registro
    └── cliente.log            # Log local de envio/recebimento
```

Por que essa separação:

- **Isolamento por serviço**: `ac/`, `servidor/` e cada `dados_<usuario>/` são
  montados apenas nos containers que realmente precisam deles (ver
  `docker-compose.yml`). O container `servidor` nunca enxerga as chaves
  privadas da AC nem dos usuarios; o container `cliente` nunca escreve nos
  dados internos da AC (`ac/raiz/`, `ac/intermediaria/`), só executa os
  scripts somente leitura que ficam em `/ac/scripts` (copiados no build da
  imagem, não neste volume).
- **Isolamento por usuário**: cada identidade (`alice`, `bruno`, `eva`, ...)
  tem seu próprio cofre cifrado com senha própria; nenhum usuário consegue
  ler o `dados_<outro_usuario>/` de outro sem a senha dele.
- **Sobrevive a `docker compose down`**: como é um bind mount para o host
  (e não um volume anônimo), apagar os containers não apaga a PKI, as
  chaves ou as mensagens. Para recomeçar do zero, apague o conteúdo desta
  pasta (ver README.md principal, seção "Resetar o ambiente").

Nada nesta pasta deve ser versionado no Git além dos `.gitkeep` (ver
`.gitignore` na raiz) — são segredos e dados gerados, não código.
