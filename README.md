# Mensageria Segura | Segurança de Software

**Dupla:**
- Antônio Rewelli de Oliveira dos Santos
- Miqueias Bento da Silva

Servidor com transporte obrigatório TLS 1.3, identidade RSA-PSS e clientes de terminal com X25519, HKDF-SHA256, AES-128-GCM e proteção contra replay. O servidor distribui chaves públicas por um canal autenticado e encaminha o conteúdo cifrado sem possuir as chaves E2E dos pares. A autenticação Google via OAuth 2.0/OIDC é obrigatória antes do registro de cada sessão. A validação manual com duas contas Google distintas foi demonstrada pelos integrantes.

## Preparar e executar

Requisitos: Python 3.11+ e OpenSSL com TLS 1.3. Validação: Python 3.12.3 e OpenSSL 3.0.13.

Na raiz do repositório, em Linux/macOS:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m scripts.generate_server_keys
```

O último comando é executado **uma vez**: cria `secrets/server.key` e `certs/server.crt`. Ele recusa sobrescrever arquivos existentes. A chave privada fica somente no servidor, com permissão `0600`; esses dois arquivos locais são ignorados pelo Git. No mesmo computador, os clientes já usam o certificado gerado. Em computadores diferentes, copie **somente o certificado** do servidor para os clientes por um meio confiável antes de conectar. Consulte [certs/README.md](certs/README.md).

Configure o OAuth Desktop no Google Cloud e mantenha o JSON local em `certs/client_secret*.json` (ignorado pelo Git). Execute o bloco abaixo **em cada terminal da demonstração**, na raiz do projeto. Ele seleciona o único JSON local e configura a audiência do servidor, sem exibir seu conteúdo:

```sh
export GOOGLE_OAUTH_CREDENTIALS="$(.venv/bin/python -c 'from pathlib import Path; p=list(Path("certs").glob("client_secret*.json")); assert len(p)==1; print(p[0].resolve())')"
export GOOGLE_CLIENT_ID="$(.venv/bin/python -c 'import json,os; print(json.load(open(os.environ["GOOGLE_OAUTH_CREDENTIALS"]))["installed"]["client_id"])')"
```

O servidor aceita `--oauth-client-id` ou `GOOGLE_CLIENT_ID`, configurado localmente, nunca pelo cliente na rede. O cliente aceita `--oauth-credenciais` ou `GOOGLE_OAUTH_CREDENTIALS`. Ambos aceitam `--auth-timeout` entre 10 e 600 segundos (padrão 180); esse prazo é separado do handshake RSA de 10 segundos.

Provisione também o **certificado TLS**, separado da identidade RSA acima. Para desenvolvimento local, siga os comandos de criação de CA e certificado em [certs/README.md](certs/README.md#desenvolvimento-local). Depois abra três terminais na raiz:

```sh
.venv/bin/python -m src.server.main --tls-certificado certs/tls/fullchain.pem --tls-chave secrets/tls/privkey.pem
# Terminais 2 (Alice) e 3 (Bob), um processo por terminal:
.venv/bin/python -m src.client.main --host 127.0.0.1 --tls-hostname localhost --tls-ca certs/tls/ca.pem
```

No Windows/PowerShell, crie o ambiente com `py -m venv .venv` e substitua `.venv/bin/python` por `.venv\Scripts\python.exe` nos comandos. A permissão POSIX `0600` se aplica a Linux/macOS; proteja a pasta `secrets` com as permissões do Windows.

O endereço padrão é `127.0.0.1:8000`. Ambos aceitam `--host` e `--port`. `--certificado` e `--chave` continuam se referindo à identidade **RSA do TP3**. `--tls-certificado` e `--tls-chave` configuram a cadeia e a chave do **transporte TLS**, com padrões `certs/tls/fullchain.pem` e `secrets/tls/privkey.pem`. O cliente usa as CAs do sistema por padrão; `--tls-ca` acrescenta uma CA local explicitamente confiável e `--tls-hostname` permite validar um nome diferente do endereço de conexão. Não existe modo sem TLS ou opção para ignorar validações.

O certificado Let's Encrypt de **`mensageria.visi.business`** foi emitido e vence em **05/03/2027**. Após copiar a cadeia e a chave conforme [o guia de integração](certs/README.md#integração-do-certificado-emitido), use-o na rede local, omitindo `--tls-ca`:

```sh
.venv/bin/python -m src.server.main --tls-certificado certs/tls/fullchain.pem --tls-chave secrets/tls/privkey.pem
# Execute em dois terminais:
.venv/bin/python -m src.client.main --host 127.0.0.1 --tls-hostname mensageria.visi.business
# Deve ser rejeitado por incompatibilidade de hostname:
.venv/bin/python -m src.client.main --host 127.0.0.1 --tls-hostname exemplo.com
```

O endereço de conexão continua sendo `127.0.0.1:8000`; a identidade TLS validada é o domínio do certificado. A emissão manual **não tem renovação automática**: renove antes do vencimento, copie novamente cadeia e chave para o projeto e reinicie o servidor. Consulte [o provisionamento TLS e DNS-01](certs/README.md#ambiente-final-com-lets-encrypt) para permissões e renovação.

**Validação operacional repetida em 05/12/2026 após a troca do par TLS:** dois clientes com o certificado real e confiança padrão do sistema negociaram TLS 1.3, trocaram mensagens E2E nos dois sentidos e rejeitaram o hostname `exemplo.com`. O certificado atual tem impressão digital SHA256 iniciada por `B7:39:9A:A2`. O `openssl s_client` confirmou `Verify return code: 0 (ok)`. A validação utilizou loopback; acessibilidade externa não foi testada. Evidências no [relatório geral](docs/relatorio-geral-implementacao.md#integração-operacional-lets-encrypt--05122026).

## Autenticação e demonstração Google

O fluxo é `TLS → AUTH_CHALLENGE → Google com PKCE → GOOGLE_AUTH → AUTH_OK + UUID → REGISTER → HANDSHAKE → READY → CLIENT_LIST → E2E`. OAuth 2.0 autoriza acesso; OpenID Connect acrescenta o ID Token usado para autenticar a pessoa. O código de autorização é trocado com PKCE S256; `state` vincula a resposta ao cliente, e o nonce OIDC vincula o token à conexão do servidor.

Com as variáveis acima configuradas, inicie o servidor com o certificado Let's Encrypt e dois clientes pelos comandos anteriores. O cliente abre o navegador para selecionar uma conta Google; use contas diferentes nos dois terminais e usuários de teste autorizados no Google Auth Platform. O callback HTTP usa somente `127.0.0.1` em porta dinâmica e é encerrado ao concluir, falhar ou cancelar. Não há fluxo de colar códigos, solicitação de senha, refresh token ou persistência de tokens.

Depois do login, confira a identidade e o UUID com `/id`, liste `/peers` e envie mensagens nos dois sentidos. Uma conexão TLS que enviar `REGISTER` sem autenticação é encerrada, sem receber o diretório. Execute os testes de rejeição com `.venv/bin/python -m pytest -v tests/test_oidc.py`. A demonstração com duas contas Google reais foi realizada pelos integrantes: login, identificação das sessões e mensagens E2E nos dois sentidos. Os testes automatizados continuam usando assinaturas temporárias, sem acessar contas reais.

O servidor verifica RS256 com as [JWKS oficiais do Google](https://www.googleapis.com/oauth2/v3/certs), `iss`, `aud`, `exp`, `iat`, `sub`, `email`, `email_verified`, `nonce` e `azp` quando aplicável. Rejeita tokens expirados; permite 30 segundos de diferença para emissão futura e idade máxima de emissão de 300 segundos mais essa tolerância. As chaves são renovadas ao expirar o cache ou faltar um `kid`, respeitando Cache-Control/Age e limite local de 300 segundos. Requisições externas têm timeout de 5 segundos e falham sem autorizar a sessão.

As sessões guardam apenas `sub` e e-mail verificado, além do estado anterior. O servidor gera um novo UUID a cada login e exige o mesmo no REGISTER. A política permite qualquer conta Google validada para a audiência configurada, sem restrição de domínio ou limite por pessoa. O token é validado no login; sua expiração posterior não encerra uma conexão já estabelecida. Desconectar exige novo login e novo desafio. O limite de 128 inclui conexões TLS aguardando autenticação.

## Usar o chat

| Comando | Ação |
| --- | --- |
| `/peers` | Lista participantes, UUID completo e impressão digital da chave pública. |
| `/msg <id> <texto>` | Envia texto ao UUID completo ou a um prefixo único, por exemplo, os oito primeiros caracteres. |
| `/id` | Mostra identidade Google e UUID da sessão. |
| `/ajuda` | Mostra os comandos. |
| `/sair` | Fecha a conexão e remove a sessão. |

Em Alice, use `/peers` e copie o ID de Bob. Envie `/msg <id-de-Bob> olá, Bob`. Responda pelo terminal de Bob usando o ID de Alice. Saia com `/sair`. Pare o servidor com `Ctrl+C`.

## Verificar a entrega

```sh
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest -v tests/test_tls.py
.venv/bin/python -m pytest -v tests/test_handshake.py tests/test_server_handshake.py
.venv/bin/python -m pytest -v tests/test_tampering.py tests/test_replay.py tests/test_integration.py
```

Base inicial em 03/12/2026: **149 testes aprovados**. Após a integração TLS: **167 testes aprovados**, incluindo os 149 anteriores e 18 casos novos. Os testes geram identidade RSA, CA, cadeia intermediária e certificados em diretórios temporários; não dependem de domínio, Internet ou arquivos de produção. O ambiente deve permitir sockets TCP locais.

A suíte completa foi repetida em 05/12/2026 após a rotação: **167 testes aprovados em 2,52 s**, sem alterações de código nesta etapa operacional.

Na conexão, os logs mostram `TLSv1.3`, `cipher=...` e, após o handshake da aplicação, `Sessão autenticada: <UUID>` no servidor e `Conectado como <UUID>` no cliente. A cipher suite é negociada pelos padrões TLS 1.3 do Python/OpenSSL; não é fixada em AES-128-GCM. O AES-128-GCM E2E permanece inalterado.

## Documentação e decisões

- [Relatório geral da implementação](docs/relatorio-geral-implementacao.md): arquitetura, protocolo, mecanismos criptográficos, validação e limitações atuais.
- [Orientações do TP3](docs/Orientações%20Trabalho%20Prático%203.md): requisitos da mensageria E2E.
- [Orientações do TP4](docs/Orientações%20Trabalho%20Prático%204.md): TLS e Google OAuth 2.0/OIDC implementados; demonstração Google real realizada pelos integrantes.
- [Provisionamento dos certificados](certs/README.md): identidade RSA pinada, CA local e TLS com Let's Encrypt.

O servidor é a autoridade confiável para o diretório de chaves. O certificado RSA pinado autentica o handshake da aplicação e o certificado TLS valida o transporte. Um servidor comprometido pode falsificar o diretório; resistir a esse cenário exigiria autenticação independente das chaves dos usuários. UUIDs identificam sessões; a identidade Google validada é associada pelo `sub`. TLS cifra os metadados em cada conexão cliente–servidor, mas o servidor ainda os conhece; tamanhos e horários do tráfego continuam observáveis na rede. Somente as mensagens entre clientes têm confidencialidade E2E.

Resultado da etapa OIDC: **206 testes aprovados**, preservando os 167 anteriores; 39 casos novos. Cenários obrigatórios também foram executados. Configuração e pendências detalhadas no relatório geral.
