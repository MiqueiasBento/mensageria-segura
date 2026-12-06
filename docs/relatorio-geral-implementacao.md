# Relatório geral da implementação

**Atualizado em:** 05/12/2026.

**Base da revisão:** código em `src/`, testes em `tests/`, scripts e requisitos disponíveis; TP4, etapa 2, na branch `feature/tp4-oidc`, a partir da implementação TLS validada.

## 1. Escopo e estado atual

A aplicação implementa mensageria de terminal entre múltiplos clientes, com servidor assíncrono, transporte obrigatório TLS 1.3, autenticação do servidor e criptografia ponta a ponta (E2E). O servidor distribui chaves públicas e encaminha mensagens cifradas; não recebe as chaves simétricas E2E dos pares.

O TP3 foi preservado e a proteção TLS do TP4 está implementada e validada com uma CA local e com o certificado público Let's Encrypt de `mensageria.visi.business`. A validação operacional ocorreu em loopback com dois clientes, confiança padrão do sistema e rejeição de hostname incorreto. **OAuth 2.0/OIDC está implementado e testado com tokens temporários; login com duas contas Google reais foi demonstrado pelos integrantes.**

Este relatório consolida o estado atual. Os relatórios individuais e documentos de arquitetura/protocolo mencionados anteriormente no README não estão presentes na árvore revisada.

## 2. Organização e responsabilidades

| Local | Responsabilidade |
| --- | --- |
| `src/client/main.py` | Interface de terminal e apresentação dos eventos. |
| `src/client/connection.py` | Conexão TCP, registro e transporte de mensagens. |
| `src/client/messaging.py` | Handshake, diretório de peers, envio e recebimento E2E. |
| `src/client/peers.py` | Estado criptográfico, nonces e proteção contra replay por peer. |
| `src/server/main.py` | Inicialização do servidor e salt comum à execução. |
| `src/server/connection.py` | Handshake, mensagens administrativas e ciclo das conexões. |
| `src/server/sessions.py` | Registro de sessões autenticadas, limite e sincronização. |
| `src/server/relay.py` | Encaminhamento de conteúdo opaco ao destinatário. |
| `src/common/` | Framing, serialização JSON, validações e constantes. |
| `src/common/tls.py` | Contextos TLS 1.3, confiança do cliente e carregamento da cadeia do servidor. |
| `src/crypto/` | Identidade RSA, handshake, X25519, HKDF e AES-GCM. |
| `tests/` e `scripts/` | Testes automatizados, cenários de aceitação e provisionamento. |

As sessões e mensagens são tratadas em memória, sem banco de dados ou histórico persistente. O registro aceita até 128 clientes por padrão e rejeita UUIDs já conectados.

## 3. Fluxo de conexão e protocolo

Antes de transmitir qualquer mensagem da aplicação, o cliente estabelece TLS 1.3 e valida a cadeia, a vigência e o hostname do certificado de transporte. A cadeia é verificada pelas CAs do sistema; uma CA adicional pode ser configurada explicitamente para desenvolvimento. O endereço de conexão e o hostname esperado podem ser diferentes. O servidor só entrega a conexão ao handler da aplicação após o handshake TLS; não existe fallback para TCP puro.

1. Após TLS, o servidor envia AUTH_CHALLENGE com nonce. O cliente executa OAuth Google com PKCE, envia GOOGLE_AUTH e recebe AUTH_OK com um UUID atribuído pelo servidor. Com esse UUID e seu par X25519 efêmero, envia REGISTER.
2. O servidor cria um par X25519 para o handshake e responde com `HANDSHAKE`, versão 1, chave pública efêmera, certificado, assinatura e salt de 16 bytes. O salt é comum aos clientes da mesma execução e renovado ao reiniciar o servidor.
3. O cliente compara o certificado recebido com a cópia provisionada, verifica sua validade e a assinatura do handshake. Ambos derivam chaves direcionais de controle a partir do ECDH cliente–servidor.
4. O cliente envia `READY` autenticado. Somente após essa prova de posse da chave o servidor registra a sessão, envia `CLIENT_LIST` e notifica os demais com `CLIENT_JOINED`.
5. Cada cliente combina sua chave privada com a chave pública de cada peer para derivar as chaves E2E. Mensagens seguem em `RELAY`; saídas são notificadas por `CLIENT_LEFT`.

Dentro do TLS, o protocolo usa JSON UTF-8 com campos binários em Base64 e prefixo de comprimento de 4 bytes, big-endian. Quadros devem conter de 1 a 65.536 bytes. JSON inválido, campos repetidos e constantes não padronizadas são rejeitados.

Depois do handshake da aplicação, as mensagens trafegam em envelopes `AUTH`, com identificador de sessão, contador por direção e HMAC-SHA256 sobre representação JSON canônica. O receptor exige exatamente o próximo contador administrativo. O HMAC autentica o controle; o TLS acrescenta confidencialidade no transporte, incluindo os metadados administrativos.

## 4. Mecanismos criptográficos

### Identidade e autenticação do servidor

O provisionamento gera RSA de 3072 bits e certificado X.509 autoassinado, válido por 365 dias. A validação aceita RSA de pelo menos 2048 bits, exige SHA256, vigência, autoassinatura e uso para assinatura digital. A chave privada deve corresponder ao certificado.

A assinatura do handshake é RSA-PSS com SHA256, MGF1-SHA256 e salt de 32 bytes, sobre o hash da transcrição:

```text
pk_efemera_servidor (32B) || pk_cliente (32B) || UUID_cliente (16B) || salt (16B)
```

A autoassinatura do certificado usa PKCS#1 v1.5; ela é distinta da assinatura RSA-PSS do handshake. O certificado é pinado por comparação em DER com a cópia confiável local. A chave de controle usa HKDF-SHA256 com contexto vinculado ao hash da transcrição e material separado por direção.

### Criptografia entre clientes

O segredo E2E é calculado por X25519. HKDF-Extract usa HMAC-SHA256 com o salt do servidor; HKDF-Expand gera chaves AES de 16 bytes com os rótulos `A2B` e `B2A`. O menor UUID em bytes define o lado A do par. Chaves X25519 de ordem baixa são rejeitadas pela operação de troca.

```text
quadro E2E = nonce (12B) || remetente (16B) || destinatário (16B)
             || seq_no (8B) || ciphertext || tag GCM (16B)
AAD        = remetente || destinatário || seq_no
nonce      = IV_base aleatório (4B) || seq_no big-endian (8B)
```

AES-128-GCM protege o conteúdo e autentica os IDs e o contador. O texto claro tem limite de **4.096 bytes**, não caracteres; o quadro E2E ocupa entre 68 e 4.164 bytes.

O estado é independente por peer e direção. O receptor aceita apenas sequência superior à última validada, permite saltos e fixa o IV base após o primeiro quadro válido. Contadores e IV de recebimento só são atualizados após validar a tag. Repetições, IDs incompatíveis, nonce inconsistente e alterações são rejeitados. O envio é bloqueado ao esgotar o contador de 64 bits.

## 5. Operação e tratamento de falhas

O endereço padrão é `127.0.0.1:8000`. Ambos aceitam `--host` e `--port`; `--chave` e `--certificado` preservam o significado RSA do TP3. O servidor acrescenta `--tls-certificado` e `--tls-chave`; o cliente acrescenta `--tls-hostname` e `--tls-ca`. Sem `--tls-hostname`, o cliente valida o endereço informado em `--host`; sem `--tls-ca`, utiliza somente a confiança padrão do sistema.

A interface oferece `/peers`, `/msg <id> <texto>`, `/id`, `/ajuda` e `/sair`. O destinatário pode ser indicado por UUID completo ou prefixo único. A lista mostra a impressão digital curta SHA256 da chave pública.

O handshake TLS tem prazo de 10 segundos e o encerramento TLS, de 5 segundos. O servidor mantém o prazo separado de 10 segundos para o handshake da aplicação; no cliente, o prazo de conexão da aplicação continua limitando o conjunto da conexão. No servidor, escritas têm prazo de 5 segundos e travas ordenam os envios por sessão e as alterações do diretório. Falhas de protocolo encerram a conexão correspondente e removem sua sessão. Destinatário ausente ou com falha de escrita gera `ERROR/UNKNOWN_CLIENT`, preservando a conexão do remetente. A reconexão exige nova chamada de conexão e renova as chaves; não há reconexão automática na interface.

Os logs registram versão TLS, cipher suite negociada e UUID da sessão autenticada, além de conexões, erros e metadados de relay (origem, destino e tamanho). O conteúdo decifrado é apresentado apenas pela interface do cliente; segredos e texto das mensagens não devem ser registrados nos logs operacionais.

## 6. Execução e validação

Requisitos: Python 3.11+ e OpenSSL com TLS 1.3. Preparação, a partir da raiz:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m scripts.generate_server_keys
```

Gere a identidade somente uma vez: o script recusa sobrescrever arquivos existentes. A chave fica em `secrets/server.key`, em PEM PKCS#8 sem senha e com permissão POSIX `0600`; o certificado fica em `certs/server.crt`. Esses caminhos são ignorados pelo Git. Distribua somente o certificado por um canal confiável.

Provisione separadamente a CA e o certificado TLS local conforme [o guia de provisionamento](../certs/README.md#desenvolvimento-local). Depois execute:

```sh
# Terminal do servidor:
.venv/bin/python -m src.server.main --tls-certificado certs/tls/fullchain.pem --tls-chave secrets/tls/privkey.pem
# Terminais de Alice e Bob, um processo por terminal:
.venv/bin/python -m src.client.main --host 127.0.0.1 --tls-hostname localhost --tls-ca certs/tls/ca.pem
```

**Validação executada em 03/12/2026:** Python 3.12.3, OpenSSL 3.0.13, dependências conforme `requirements.txt`, pytest 9.1.1 e cryptography 50.0.2. A suíte inicial, antes de modificar o código, teve **149 testes aprovados em 0,76 s**, sem falhas preexistentes.

```sh
.venv/bin/python -m pytest -q
# 167 passed in 2.66s
```

A suíte mantém os **149 testes anteriores** e acrescenta **18 casos TLS**. A cobertura funcional anterior inclui derivação de chaves, AEAD, framing, provisionamento, pinning, assinatura, adulteração do handshake e diretório, replay administrativo e E2E, reconexão, concorrência, limites e política de logs. Apenas as fixtures de provisionamento e três chamadas de conexão de `test_initial_server.py` foram adaptadas ao novo transporte; as verificações anteriores foram preservadas.

Os novos casos verificam TLS 1.3 e cadeia intermediária, hostname separado do endereço, rejeição de TLS 1.2, TCP puro, CA desconhecida, confiança padrão sem a CA local, hostname incorreto, certificado expirado, cadeia incompleta, certificado/chave ausentes ou inválidos, chave incompatível ou cifrada, timeout sem fallback e handshake TP3 com mensagens E2E bidirecionais. Os testes geram certificados em diretórios temporários e não dependem de serviços externos. Não há limiar de cobertura configurado.

Também foi executada uma demonstração automatizada da CLI com **três processos reais** (servidor, Alice e Bob), utilizando os comandos OpenSSL do guia em diretório temporário. O handshake RSA, a troca de mensagens nos dois sentidos e `/sair` funcionaram, com todos os processos encerrados corretamente. A negociação observada foi **TLSv1.3 / TLS_AES_256_GCM_SHA384**. Os UUIDs autenticados apareceram no servidor e o texto das mensagens não apareceu em seus logs. Essa verificação usa CA local e não substitui a validação pública exigida pelo professor.

O comando `.venv/bin/python -m scripts.testes_obrigatorios` também foi executado: os **sete grupos**, totalizando **40 casos**, passaram sobre TLS, incluindo adulteração e replay. Para testar apenas o transporte, use `.venv/bin/python -m pytest -v tests/test_tls.py`.

### Integração operacional Let's Encrypt — 05/12/2026

O certificado público atual em `certs/tls/fullchain.pem` apresenta SAN `mensageria.visi.business`, emissor Let's Encrypt `YE2`, número de série `050AAC63C100E28C78C0DFB5CFE640F595A2` e validade até **05/03/2027 às 15:55:32 (America/Fortaleza)**. Sua impressão digital SHA256 é `b7399aa27bb09e0fe9a7ee65fd0903f40fb24485a6231843c3ab1517be25711e`. A cadeia contém quatro certificados e passou na verificação `openssl verify -purpose sslserver -verify_hostname mensageria.visi.business`, usando as intermediárias do arquivo e a confiança padrão do sistema.

Após a exposição da chave TLS anterior, o integrante reemitiu o certificado com `--new-key` e substituiu os arquivos ativos do projeto. A comparação entre o ponto público anteriormente conhecido e a chave pública do novo certificado confirmou que a chave foi efetivamente trocada. O certificado anterior, com impressão digital iniciada por `8138598b`, não está mais nos caminhos ativos. A revogação do certificado anterior foi posteriormente confirmada na CRL assinada do emissor YE2, conforme a seção de consolidação abaixo.

A cadeia local tem permissão `0644`, a chave `secrets/tls/privkey.pem`, `0600`, e seu diretório, `0700`. `git check-ignore` confirmou a exclusão de `certs/tls/fullchain.pem` e `secrets/tls/privkey.pem`; nenhum desses arquivos está versionado. A chave foi copiada pelo integrante com acesso administrativo, e o contexto TLS carregou a cadeia e a chave com sucesso. A identidade RSA existente do TP3 foi preservada.

Sem alterar código ou testes, foram executados os processos reais da CLI: servidor em `127.0.0.1:8000` e dois clientes com `--host 127.0.0.1 --tls-hostname mensageria.visi.business`, **sem `--tls-ca`**. Resultados:

- Ambos negociaram **TLSv1.3 / TLS_AES_256_GCM_SHA384** e concluíram o handshake RSA do TP3.
- `/peers` identificou o outro participante nos dois clientes; mensagens E2E foram entregues nos dois sentidos após a rotação do par TLS.
- O cliente com `--tls-hostname exemplo.com` encerrou com código 1 e `CERTIFICATE_VERIFY_FAILED: Hostname mismatch`, antes do registro da sessão.
- `openssl s_client -connect 127.0.0.1:8000 -servername mensageria.visi.business -verify_hostname mensageria.visi.business -verify_return_error -tls1_3` concluiu com código 0, TLSv1.3 e `Verify return code: 0 (ok)`.
- Os logs do servidor mostraram exatamente duas sessões autenticadas e não continham o texto das mensagens. Os clientes saíram com `/sair` e código 0; o servidor foi encerrado corretamente após a verificação. Nenhum serviço de demonstração permaneceu em execução.

Essa validação comprova a confiança pública e a identidade TLS do servidor, mesmo com o endereço de conexão em loopback. Acessibilidade externa por DNS, roteamento e firewall não foi testada.

A validação da CLI e da cadeia foi repetida com o novo par TLS. A suíte completa também foi repetida: **167 testes aprovados em 2,52 s**, sem mudanças no código ou nos testes. Os comandos de integração e o teste negativo com `--tls-hostname exemplo.com` estão em [certs/README.md](../certs/README.md#integração-do-certificado-emitido).

## 7. Limitações e próximos requisitos

| Aspecto | Estado verificado |
| --- | --- |
| Confidencialidade e integridade E2E | Implementadas com X25519, HKDF e AES-GCM. |
| Autenticação do servidor e controle | Pinning, RSA-PSS e envelopes HMAC implementados. |
| Identidade de pessoas | Google sub e e-mail verificado associados à sessão. |
| Transporte TLS 1.3 | Validado com CA local e certificado Let's Encrypt real, confiança do sistema e hostname verificado, em loopback. |
| Login Google e validação OIDC | Implementados com PKCE, ID Token e JWKS; demonstração com duas contas Google reais relatada pelos integrantes. |
| Autorização | Qualquer conta Google validada para a audiência configurada; sem restrição adicional por domínio. |
| Persistência e entrega offline | Ausentes; comunicação depende de sessões conectadas. |

O servidor é a autoridade confiável do diretório. Se comprometido durante a comunicação, pode substituir chaves públicas e intermediar sessões; o pinning não fornece autenticação independente entre pessoas. TLS protege os metadados em trânsito, mas o servidor continua conhecendo o diretório e o roteamento; tamanhos e horários dos pacotes continuam observáveis.

O uso de chaves X25519 efêmeras evita que apenas a obtenção futura da chave RSA permita derivar as chaves E2E passadas, desde que os segredos efêmeros não sejam recuperados. Não há ratchet por mensagem nem garantia de apagamento seguro da memória em Python.

O domínio, a emissão Let's Encrypt, o provisionamento local e a demonstração do chat com confiança pública do sistema foram concluídos. O procedimento está em [certs/README.md](../certs/README.md#ambiente-final-com-lets-encrypt). A emissão manual não possui renovação automática configurada: antes de **05/03/2027**, é necessário renovar, copiar novamente cadeia e chave para o projeto e reiniciar o servidor. Não há recarga automática nem checagem online de revogação configurada. Para uso entre máquinas, rota e firewall dependem da rede da apresentação; essa acessibilidade externa não foi validada.

Authorization Code com PKCE e validação de ID Tokens foram integrados nesta etapa, conforme o enunciado do TP4. O login humano em duas contas Google foi demonstrado pelos integrantes, com evidências descritas na consolidação abaixo.

## 8. Decisões e arquivos da etapa TLS

Foram utilizados somente `ssl` e `asyncio`, sem novas dependências. Os contextos fixam versões mínima e máxima em TLS 1.3. O cliente mantém `CERT_REQUIRED` e verificação de hostname; `--tls-ca` adiciona confiança local, sem remover as CAs padrão. Certificado e chave são carregados antes da abertura da porta. Configuração inválida impede a inicialização; a chave TLS deve estar sem senha e com acesso restrito, como a chave produzida pelo Certbot. Chaves cifradas são recusadas sem abrir prompt interativo.

A negociação utiliza as cipher suites TLS 1.3 do Python/OpenSSL. `TLS_AES_128_GCM_SHA256` é uma possibilidade, mas não é imposta: a API `set_ciphers()` do Python 3.11 não controla essas suites, conforme a [documentação oficial](https://docs.python.org/3.11/library/ssl.html#tls-1-3). A suite efetiva é exibida para demonstração. Nenhum algoritmo do TP3 foi alterado.

| Arquivos criados ou modificados | Alteração |
| --- | --- |
| `src/common/tls.py` (novo) | Contextos, limites de versão, cadeia TLS e prazos. |
| `src/server/main.py`, `src/server/connection.py` | Inicialização TLS, parâmetros CLI e logs de negociação/sessão. |
| `src/client/connection.py`, `src/client/messaging.py`, `src/client/main.py` | Conexão TLS validada e passagem da configuração pela CLI. |
| `tests/conftest.py`, `tests/test_initial_server.py`, `tests/test_tls.py` (novo) | CA/cadeia temporárias, adaptação do transporte e casos novos. |
| `.gitignore` | Exclusão dos arquivos TLS locais, PEM, chaves e arquivos de ambiente. |
| `README.md`, `certs/README.md`, este relatório | Execução, provisionamento local/público e resultados. |

No início havia alterações locais no README, este relatório ainda não versionado e `AGENTS.md` não versionado. O conteúdo da documentação anterior foi incorporado e atualizado; `AGENTS.md` foi preservado fora dos commits desta etapa. As orientações do TP2 não foram encontradas no repositório; foram lidas as orientações disponíveis do TP3/TP4, o README, o relatório e o guia de certificados.

Commits da etapa, sem push ou merge:

- `6ef5d6b` — `feat(tls): proteger conexões com TLS 1.3 obrigatório`.
- `deef7e2` — `test(tls): validar transporte seguro e preservar regressões do TP3`.
- `docs(tls): documentar certificados, execução e resultados da etapa` — documentação, incluindo este relatório.
- `docs(tls): registrar validação operacional com certificado Let's Encrypt` — integração pública, resultados e renovação, sem alterações no código.
- `docs(tls): registrar rotação da chave e repetir validação operacional` — identificação do certificado atual e resultados após a substituição do par TLS.

## Preparação para a apresentação

| Arquivo e funções | O que explicar |
| --- | --- |
| `src/common/tls.py`: `criar_contexto_servidor`, `criar_contexto_cliente` | TLS 1.3 obrigatório, cadeia de confiança e separação dos certificados. |
| `src/server/main.py`: `iniciar_servidor`; `src/client/connection.py`: `conectar` | Integração com asyncio, endereço versus hostname e prazos. |
| `src/client/messaging.py`: `conectar`, `_handshake`; `src/server/connection.py`: `atender_cliente` | TLS → REGISTER → HANDSHAKE RSA → READY → diretório autenticado. |
| `src/client/peers.py`: `preparar_envio`, `processar_recebimento`; `src/server/relay.py`: `encaminhar` | E2E, adulteração/replay e por que o relay não decifra o conteúdo. |
| `tests/test_tls.py` e `tests/test_integration.py` | Evidências de negociação, rejeições e preservação das garantias do TP3. |

## 9. Etapa OIDC — implementação e validação

A suíte inicial executada antes das alterações teve **167 testes aprovados em 2,59 s**. O JSON OAuth Desktop foi identificado sem exibir conteúdo; estava sem proteção no Git. A regra `client_secret*.json` foi acrescentada antes dos commits, e foi confirmado que o arquivo não está rastreado. O AGENTS.md local foi preservado fora dos commits. O certificado Let's Encrypt atual e todos os mecanismos criptográficos do TP3 foram preservados.

Foram adicionados `src/client/google_auth.py`, `src/server/token_validator.py` e `tests/test_oidc.py`. Foram modificados os módulos de inicialização, conexão, mensageria e sessões, requirements.txt, .gitignore, fixtures e testes de integração, além do README e deste relatório. A adaptação da reconexão exige um novo UUID atribuído pelo servidor; as verificações de novas chaves, contadores e rejeição de replay continuam presentes. O teste de UUID duplicado injeta uma colisão no gerador somente nos testes para preservar a verificação do registro.

Dependências: google-auth-oauthlib 1.5.0 (com google-auth 2.63.3), PyJWT 2.15.1 e dependências transitivas requests/requests-oauthlib/oauthlib, todas fixadas em requirements.txt. google-auth-oauthlib fornece o fluxo Desktop, state e geração PKCE S256; PyJWT verifica a assinatura RS256 usando as JWKS JSON oficiais de `https://www.googleapis.com/oauth2/v3/certs`, em vez do endpoint de certificados X.509 PEM. Não houve implementação manual de assinatura JWT ou PKCE. Referências: [Google OIDC](https://developers.google.com/identity/openid-connect/openid-connect) e [PyJWT](https://pyjwt.readthedocs.io/en/stable/api.html).

O fluxo completo é TLS 1.3 → desafio exclusivo → login Google com Authorization Code + PKCE → ID Token → validação → UUID gerado pelo servidor → REGISTER com esse UUID → assinatura RSA-PSS e pinning → READY → diretório AUTH → E2E. State protege a resposta OAuth ao cliente; nonce associa o ID Token ao desafio daquela conexão. O callback é HTTP em 127.0.0.1, porta dinâmica, com logs de acesso suprimidos e encerramento em sucesso, falha, timeout ou cancelamento. A operação roda em thread; não bloqueia o event loop. A interface continua com os mesmos comandos; /id acrescenta identidade Google.

O validador fixa RS256 e a audiência do servidor; verifica assinatura, emissor Google, expiração, emissão, sub não vazio, e-mail e email_verified estritamente verdadeiro, nonce e azp quando presente ou necessário por múltiplas audiências. Rejeita expiração já atingida; a tolerância temporal de 30 segundos vale para emissão futura, e a idade máxima aceita é 300 segundos mais tolerância. O token nunca é guardado na sessão: somente sub e e-mail verificado. O cache respeita Cache-Control/Age, até 300 segundos; kid desconhecido força atualização, sem aceitar chave enviada pelo cliente. As chamadas externas usam timeout de 5 segundos; falhas negam o login. Há prazo humano de 180 segundos, configurável de 10 a 600, independente dos 10 segundos do handshake RSA. Até 128 conexões TLS, incluindo pendentes, são admitidas.

A autorização mínima permite contas Google com token válido para a audiência configurada. Várias sessões da mesma conta são permitidas. Não há restrição por domínio nem persistência. A expiração do ID Token após autenticação não derruba a sessão: ele comprova o login, enquanto a sessão dura até a desconexão. Não há refresh token ou renovação silenciosa; cada conexão exige autenticação com novo nonce e UUID.

**Resultados:** 206 testes aprovados em 3,40 s (167 anteriores e 39 casos novos), incluindo tokens realmente assinados com chaves temporárias e JWKS controladas, adulteração, claims, replay entre conexões, identidade, limites, PKCE S256, state, callback HTTP local, cancelamento, ausência de ID Token e timeout. Os sete grupos obrigatórios (40 casos) foram repetidos. `pip check` não encontrou incompatibilidades. Uma verificação adicional com os processos da aplicação, certificado Let's Encrypt real e confiança padrão do sistema confirmou TLS 1.3 e rejeição de REGISTER sem autenticação, sem registrar sessão nem enviar o diretório. Não foi realizado login Google real nem acesso automatizado às contas.

**Execução manual:** siga o bloco de configuração de GOOGLE_OAUTH_CREDENTIALS e GOOGLE_CLIENT_ID no README, em cada terminal. Inicie o servidor com `--tls-certificado certs/tls/fullchain.pem --tls-chave secrets/tls/privkey.pem`. Abra dois clientes com `--host 127.0.0.1 --tls-hostname mensageria.visi.business`; não use --tls-ca. Selecione contas de teste diferentes no navegador, confira /id e /peers, e troque mensagens E2E nos dois sentidos. Confira que apenas metadados aparecem no servidor. A demonstração com duas contas e entrega real foi **realizada pelos integrantes**, que forneceram os logs do servidor e dos dois clientes. Clientes antigos anônimos são incompatíveis e não recebem o diretório. Os comandos anteriores deste relatório referentes à etapa TLS pressupõem agora a configuração OAuth descrita no README.

**Preparação para a apresentação:** estudar `google_auth.carregar_fluxo`, `obter_token` e `autenticar` (PKCE, state, nonce e callback); `ValidadorToken.validar` e `_obter_chave` (assinatura, claims e cache); `atender_cliente` (etapas, nonce, UUID e admissão); `Cliente.conectar` e `RegistroSessoes.registrar_cliente` (integração e associação de identidade). Os testes em test_oidc.py mostram as rejeições sem usar contas reais.

Commits OIDC (sem push ou merge): `a7b24e4` — fluxo Google com PKCE; `def90aa` — validação e sessões; `73b9bec` — testes; `docs(oidc): documentar configuração e execução do TP4` — README, guia de certificados e este relatório. Nenhum JSON OAuth, certificado, chave ou token foi incluído.

## 10. Consolidação da validação operacional

Os integrantes forneceram evidências de login Google real em duas contas distintas, uma pessoal e uma institucional. Os clientes receberam UUIDs distintos, apresentaram a identidade autenticada e trocaram mensagens nos dois sentidos, sob TLSv1.3 com TLS_AES_256_GCM_SHA384. Essa validação manual foi executada pelos integrantes; a revisão conferiu os logs fornecidos e o código correspondente, sem acessar suas contas.

Os logs do servidor mostram conexões, UUIDs autenticados e relays com origem, destino e tamanho (96 e 114 bytes), sem texto das mensagens. `src/server/sessions.py` guarda `sub` e e-mail verificado em `Sessao.identidade`; não é necessário imprimir esses dados em cada relay. `src/server/relay.py` encaminha o payload opaco e registra apenas metadados. Os textos aparecem nas interfaces dos clientes, como esperado. Os avisos do processo do navegador no segundo terminal não impediram o login e a entrega demonstrados. Nenhum e-mail pessoal, sub real, token ou conteúdo integral das conversas foi copiado para a documentação.

A suíte completa foi repetida nesta consolidação: **206 testes aprovados em 3,58 s**, incluindo verificações da política de logs e do estado de identidade das sessões. A branch de implementação permanece `feature/tp4-oidc`, com commits separados por implementação, testes e documentação; não houve squash, reescrita do histórico, push ou merge automático. O AGENTS.md local não versionado foi preservado. As credenciais OAuth, a cadeia TLS e a chave privada continuam ignoradas e não rastreadas.

**Revogação do certificado anterior confirmada:** o certificado arquivado de serial `05EF0D740E17B0FA4FEBB03E7E913892144F` indica a partição `http://ye2.c.lencr.org/80.crl`. A lista foi obtida por HTTPS em [ye2.c.lencr.org/80.crl](https://ye2.c.lencr.org/80.crl), e sua assinatura foi verificada com a chave pública do intermediário YE2 presente na cadeia já validada. A CRL estava vigente na consulta de **05/12/2026 às 22:21:51 (America/Fortaleza)**: emitida em `2026-12-06T00:58:54Z`, com próxima atualização em `2026-12-15T00:58:53Z`. O serial antigo consta como revogado em `2026-12-05T19:53:47Z`, ou **05/12/2026 às 16:53:47 no horário de Fortaleza**, com motivo `key_compromise`. Assim, a confirmação é independente da emissão do novo certificado e do relato do integrante. A consulta inicial às partições 0–63 era inconclusiva porque o certificado antigo aponta para a partição 80. Essa verificação operacional não adiciona consulta automática de CRL à aplicação nem garante que todo cliente externo consulte a revogação.
