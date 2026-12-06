# Provisionamento dos certificados

Após a integração OIDC, os comandos de servidor e cliente deste guia exigem também as variáveis OAuth descritas no [README](../README.md#preparar-e-executar). Os certificados continuam independentes do login Google.

## Identidade RSA do TP3

Há dois mecanismos independentes. `--certificado` e `--chave` configuram a identidade RSA pinada do handshake da aplicação. `--tls-certificado` e `--tls-chave` configuram o transporte TLS 1.3. **Não substitua o certificado RSA pelo certificado TLS.**

Execute da raiz do projeto:

```sh
.venv/bin/python -m scripts.generate_server_keys
```

O gerador cria uma chave RSA de 3072 bits em `secrets/server.key` e um certificado X.509 autoassinado em `certs/server.crt`. A validade é de 365 dias. O certificado usa SHA256 e autoassinatura PKCS#1 v1.5; as assinaturas do **handshake** usam RSA-PSS.

A chave privada é PKCS#8 PEM sem senha, protegida por permissão `0600` em sistemas POSIX. Não a envie aos clientes e não a versione. O certificado contém somente informação pública. Os caminhos padrão são locais e estão no `.gitignore`.

### Provisionamento RSA

1. Gere a identidade na máquina do servidor.
2. Copie somente `server.crt` para cada cliente por um meio confiável.
3. Use `--certificado CAMINHO` se o cliente guardar a cópia fora de `certs/server.crt`.
4. Inicie o servidor e os clientes.

Cada cliente compara o certificado recebido com sua cópia local, em DER, e verifica a vigência e o perfil de assinatura. O servidor também confere se a chave privada corresponde ao certificado. Nenhum lado gera confiança automaticamente durante uma conexão.

### Renovação RSA

O gerador não substitui arquivos existentes. Para renovar, gere outro par em caminhos novos:

```sh
.venv/bin/python -m scripts.generate_server_keys --chave secrets/servidor-novo.key --certificado certs/servidor-novo.crt
```

Pare o servidor, provisione o novo certificado nos clientes e inicie com `--chave secrets/servidor-novo.key --certificado certs/servidor-novo.crt`. Inicie os clientes com a cópia correspondente em `--certificado`. Retire os arquivos antigos somente depois de concluir a troca. Um cliente com o certificado anterior deve rejeitar o novo servidor.

A identidade RSA da aplicação não utiliza uma AC nem serviço de revogação. Sua confiança é a cópia exata previamente provisionada, mesmo quando o transporte usa uma cadeia pública.

## Desenvolvimento local

O ambiente local usa uma CA de teste explícita; ele não comprova o requisito final de certificado Let's Encrypt. Os comandos abaixo requerem OpenSSL 3 e shell Linux/macOS. Execute na raiz, em destinos ainda não utilizados; para renovar, use novos caminhos. O gerador RSA anterior é independente e deve ser executado uma vez.

```sh
umask 077
mkdir -p secrets/tls certs/tls
openssl req -x509 -newkey rsa:2048 -noenc -sha256 -days 7 \
  -keyout secrets/tls/ca.key -out certs/tls/ca.pem \
  -subj '/CN=Mensageria CA local' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey rsa:2048 -noenc \
  -keyout secrets/tls/privkey.pem -out certs/tls/server.csr -subj '/CN=localhost'
cat > certs/tls/server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -in certs/tls/server.csr -CA certs/tls/ca.pem \
  -CAkey secrets/tls/ca.key -CAcreateserial -days 7 -sha256 \
  -extfile certs/tls/server.ext -out certs/tls/fullchain.pem
```

Essa CA assina diretamente o certificado local; portanto, não há intermediária a incluir no `fullchain.pem` local. Não instale essa CA globalmente no sistema. Forneça-a explicitamente ao cliente, mantendo validação de cadeia, vigência e hostname:

```sh
# Servidor:
.venv/bin/python -m src.server.main --host 127.0.0.1 --port 8000 \
  --certificado certs/server.crt --chave secrets/server.key \
  --tls-certificado certs/tls/fullchain.pem --tls-chave secrets/tls/privkey.pem
# Alice e Bob: execute uma vez em cada terminal.
.venv/bin/python -m src.client.main --host 127.0.0.1 --port 8000 \
  --tls-hostname localhost --tls-ca certs/tls/ca.pem --certificado certs/server.crt
```

Copie somente os certificados públicos necessários aos clientes, por meio confiável. Nunca distribua `ca.key`, `privkey.pem` ou `server.key`. Os arquivos TLS locais e chaves privadas são ignorados pelo Git. Em Windows, use as ferramentas equivalentes e restrinja as permissões das pastas de segredos.

## Ambiente final com Let's Encrypt

O certificado atual de `mensageria.visi.business` foi reemitido com nova chave em 05/12/2026, com vencimento em **05/03/2027 às 15:55:32 (America/Fortaleza)**. Sua impressão digital SHA256 começa com `B7:39:9A:A2`; a identificação completa e a verificação da troca de chave constam no relatório geral. A cadeia pública copiada para o projeto passou na verificação OpenSSL com as autoridades confiáveis do sistema. A emissão foi manual e, conforme o resultado do Certbot, **não há renovação automática configurada**.

A revogação do certificado anterior (serial `05EF0D740E17B0FA4FEBB03E7E913892144F`) foi confirmada na CRL assinada do emissor YE2, partição 80, com motivo de comprometimento de chave. A chave atual é diferente da anterior; os detalhes da verificação estão no relatório geral.

### Integração do certificado emitido

Na raiz do projeto, copie os arquivos com o usuário que executará o chat:

O Certbot pode ser executado de qualquer diretório, pois seus arquivos estão em `/etc/letsencrypt`. Os destinos relativos abaixo dependem de estar na raiz deste repositório; se estiver em outra pasta, utilize os caminhos absolutos do projeto como destinos. Após reemitir, copie os dois arquivos novamente, mesmo que a data de vencimento continue no mesmo dia.

```sh
mkdir -p certs/tls secrets/tls
chmod 700 secrets/tls
sudo install -m 644 -o "$(id -u)" -g "$(id -g)" \
  /etc/letsencrypt/live/mensageria.visi.business/fullchain.pem certs/tls/fullchain.pem
sudo install -m 600 -o "$(id -u)" -g "$(id -g)" \
  /etc/letsencrypt/live/mensageria.visi.business/privkey.pem secrets/tls/privkey.pem
git check-ignore certs/tls/fullchain.pem secrets/tls/privkey.pem
```

O último comando deve listar os dois caminhos. Preserve `certs/server.crt` e `secrets/server.key`, que continuam sendo a identidade RSA do TP3. Para a apresentação local com certificado público:

```sh
# Servidor, no primeiro terminal:
.venv/bin/python -m src.server.main \
  --tls-certificado certs/tls/fullchain.pem --tls-chave secrets/tls/privkey.pem
# Alice e Bob, um processo em cada terminal:
.venv/bin/python -m src.client.main \
  --host 127.0.0.1 --tls-hostname mensageria.visi.business
# Teste negativo: deve falhar antes do handshake da aplicação.
.venv/bin/python -m src.client.main --host 127.0.0.1 --tls-hostname exemplo.com
```

Não utilize `--tls-ca`: os clientes devem validar a cadeia pública pela confiança padrão do sistema. `/peers` identifica o destinatário; `/msg <id> Teste com certificado Let's Encrypt` verifica a entrega. Confira `TLSv1.3`, a cipher suite e os UUIDs autenticados nos logs.

Validação repetida em **05/12/2026 após a rotação da chave**, com os processos reais da CLI em loopback: dois clientes negociaram `TLSv1.3 / TLS_AES_256_GCM_SHA384`, concluíram o handshake RSA e trocaram mensagens nos dois sentidos. O hostname incorreto foi rejeitado com `CERTIFICATE_VERIFY_FAILED: Hostname mismatch` e código de saída 1. O `openssl s_client` verificou a cadeia e o hostname corretos com `Verify return code: 0 (ok)`. Os logs do servidor não continham o texto das mensagens. Detalhes no [relatório geral](../docs/relatorio-geral-implementacao.md#integração-operacional-lets-encrypt--05122026).

Antes do vencimento, repita o comando Certbot usado na emissão e conclua o desafio DNS solicitado, ou configure um mecanismo de renovação apropriado. As cópias feitas com `install` não acompanham automaticamente os arquivos em `/etc/letsencrypt/live/`: após renovar, **copie novamente tanto a cadeia quanto a chave**, confira as permissões e reinicie o servidor. Não é necessário substituir o certificado RSA do TP3 para renovar o TLS.

### Emissão em outro domínio

As instruções abaixo servem para novos provisionamentos e dependem dos integrantes:

1. Escolha um domínio sob seu controle e obtenha acesso à sua zona DNS. Sem domínio ou autorização sobre o DNS, mantenha o ambiente local e registre a validação pública como pendente.
2. Instale o Certbot conforme as instruções oficiais da plataforma. DNS-01 permite emitir para um domínio por comprovação via registro TXT, sem expor o servidor de chat à Internet durante a emissão. Veja [os desafios Let's Encrypt](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge).
3. Para uma emissão manual, substitua o domínio abaixo pelo real e execute:

   ```sh
   sudo certbot certonly --manual --preferred-challenges dns -d chat.seudominio.com.br
   ```

4. Publique no DNS o registro TXT `_acme-challenge.chat.seudominio.com.br` com o valor fornecido pelo Certbot. Aguarde sua propagação e só então confirme a validação. O registro deve ser visível publicamente, mesmo quando o chat estiver em rede local.
5. Configure o servidor com `fullchain.pem` (certificado seguido das intermediárias) e `privkey.pem` em `/etc/letsencrypt/live/chat.seudominio.com.br/`. Conceda ao usuário do processo apenas o acesso de leitura necessário aos arquivos e diretórios; não torne a chave privada pública nem execute o chat como root para contornar permissões.

```sh
.venv/bin/python -m src.server.main --host 0.0.0.0 --port 8000 \
  --certificado certs/server.crt --chave secrets/server.key \
  --tls-certificado /etc/letsencrypt/live/chat.seudominio.com.br/fullchain.pem \
  --tls-chave /etc/letsencrypt/live/chat.seudominio.com.br/privkey.pem
.venv/bin/python -m src.client.main --host chat.seudominio.com.br --port 8000 \
  --certificado certs/server.crt
# Se o destino estiver em um IP/rede local diferente do DNS público:
.venv/bin/python -m src.client.main --host 192.168.1.10 --port 8000 \
  --tls-hostname chat.seudominio.com.br --certificado certs/server.crt
```

O cliente usa a confiança pública do sistema; omita `--tls-ca` no ambiente final. Configure resolução DNS, rota e firewall para a porta do chat conforme a rede da demonstração. DNS-01 resolve a emissão, mas não garante conectividade entre os clientes e o servidor.

A renovação com `--manual` exige repetir a intervenção no DNS; para automatizar, utilize um plugin DNS do provedor ou hooks de autenticação apropriados. Mantenha credenciais da API DNS fora do repositório. Após renovar, reinicie o servidor para carregar a nova cadeia. Consulte o [guia oficial do Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html#manual).

## Validação e demonstração

O código fixa as versões mínima e máxima em TLS 1.3, com handshake de até 10 segundos e encerramento TLS de até 5 segundos. Configurações inválidas interrompem a inicialização; falhas de certificado, hostname ou handshake não provocam fallback para TCP puro. A chave TLS deve estar sem senha, protegida pelas permissões do sistema, como `privkey.pem` do Certbot; arquivos cifrados são recusados sem solicitar senha interativamente.

Os contextos utilizam os padrões de cipher suites TLS 1.3 do Python/OpenSSL. A API `SSLContext.set_ciphers()` do Python 3.11 não restringe essas suites; por isso, não se tenta fixar `TLS_AES_128_GCM_SHA256` com uma configuração de TLS 1.2. A suite efetiva aparece em `cipher=...`, junto de `TLSv1.3`. Veja a [documentação oficial do Python](https://docs.python.org/3.11/library/ssl.html#tls-1-3).

Inicie servidor e dois clientes, confira esses logs e os UUIDs autenticados, liste `/peers` e envie `/msg <id> olá` nos dois sentidos. Para o transporte público, também é possível conferir:

```sh
openssl s_client -connect chat.seudominio.com.br:8000 \
  -servername chat.seudominio.com.br -verify_hostname chat.seudominio.com.br \
  -verify_return_error -tls1_3
```

Esse comando verifica somente o transporte; sem concluir a autenticação Google, o servidor encerra a conexão após o prazo de autenticação; o comando não testa o login nem a mensageria. Os testes completos e independentes de serviços externos são executados com `.venv/bin/python -m pytest -q`.

TLS autentica o transporte; o login Google/OIDC, integrado posteriormente, autentica as pessoas. O servidor continua conhecendo os metadados administrativos; somente o conteúdo das mensagens possui proteção E2E. Tamanhos e horários dos pacotes continuam observáveis. Não há recarga automática dos certificados nem garantia de revogação online por OCSP/CRL configurada pela aplicação.
