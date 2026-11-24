# Trabalho Prático 4: Extensão do Sistema de Mensageria Segura com TLS + OAuth 2.0 / OIDC (Google)

**Disciplina:** Segurança da Informação  
**Professor:** Michel Sales

## Objetivo

Este trabalho prático complementa o Trabalho Prático 3, adicionando duas novas camadas de segurança ao sistema de mensageria segura multi‑cliente:

- Proteção do canal de transporte via TLS 1.3
- Autenticação e autorização de usuários via OAuth 2.0 / OpenID Connect (OIDC) usando Google Identity

O objetivo é integrar essas duas camadas sem alterar o modelo E2E já implementado no TP3.

Ou seja:

- O canal TCP agora é protegido por TLS, garantindo confidencialidade e integridade no transporte.
- A identidade do usuário é validada pelo Google, e o servidor só aceita conexões autenticadas.
- A criptografia ponta‑a‑ponta (ECDHE + AES‑GCM) continua funcionando exatamente como antes.

---

## 1. Motivação e Justificativa

O TP3 já garantia:

- Confidencialidade E2E
- Integridade
- Autenticidade do servidor
- Sigilo perfeito
- Anti‑replay

Porém, ainda faltavam dois elementos importantes:

### 1.1. Segurança do canal de transporte

Sem TLS, metadados como:

- `client_id`
- `pk_C` (chave pública efêmera)
- `framing TCP`

eram enviados em texto claro.

Embora isso não comprometa o E2E, expõe informações sensíveis sobre:

- quem está conectado
- quando
- tamanho das mensagens
- chaves públicas efêmeras

### 1.2. Autenticação real de usuários

No TP3, o `client_id` era apenas um UUID arbitrário.

Agora queremos:

- associar cada sessão a um usuário real
- impedir conexões anônimas
- permitir auditoria e controle de acesso

---

## 2. TLS 1.3 no Canal Cliente‑Servidor

### 2.1. Objetivo

Proteger o canal TCP entre cliente e servidor com:

- Confidencialidade
- Integridade
- Autenticação do servidor

### 2.2. Mecanismo

O servidor passa a usar:

- Certificado X.509 válido emitido por uma AC confiável, preferencialmente Let's Encrypt
- TLS 1.3 obrigatório
- Cipher suites modernas (ex.: `TLS_AES_128_GCM_SHA256`)
- Verificação de hostname no cliente usando a cadeia de confiança da AC

### 2.3. Impacto no protocolo

O handshake do TP3 continua existindo, mas agora ocorre dentro do túnel TLS.

Isso significa:

- `pk_C`, `client_id` e `salt_srv` passam a viajar cifrados
- A assinatura RSA do servidor continua existindo (defesa em profundidade)
- O servidor continua incapaz de decifrar mensagens E2E

Nota: o certificado TLS deve ser emitido por uma AC confiável. Neste trabalho, os alunos deverão usar certificados gerados pelo Let's Encrypt, de modo que o cliente valide a cadeia de confiança padrão e o hostname do servidor sem depender de autoassinatura.

### 2.4. Benefícios

- Proteção contra sniffing e MITM no transporte
- Ocultação de metadados
- Redução de superfície de ataque

---

## 3. Autenticação e Autorização com OAuth 2.0 / OIDC (Google)

### 3.1. Objetivo

Garantir que somente usuários autenticados pelo Google possam usar o sistema.

Nota: neste documento, o `client_id` do Google/OIDC refere-se ao identificador da aplicação registrada no Google. O `client_id` do protocolo de mensageria é o UUIDv4 gerado internamente para identificar a sessão do cliente no TP3.

### 3.2. Fluxo de Autenticação

O cliente realiza:

1. Abre navegador para login Google.
2. Solicita `scope=openid email profile` para receber os claims necessários.
3. Recebe um ID Token (JWT) contendo:
   - `sub` (identificador único do usuário Google)
   - `email` (quando o escopo email foi autorizado)
   - `email_verified` (quando o email foi verificado pelo Google)
   - `name` (quando o escopo profile foi autorizado)
   - `picture` (opcional)
4. O cliente envia o ID Token ao servidor durante o handshake inicial.
5. O servidor valida:
   - assinatura do JWT (chaves públicas JWKS do Google)
   - expiração (`exp`)
   - emissão (`iss = accounts.google.com` ou `https://accounts.google.com`)
   - audiência (`aud = client_id da aplicação Google`)
   - `iat` para garantir que o token não é muito antigo
   - `nonce` se for usado no fluxo Authorization Code + PKCE
   - `email_verified` antes de confiar no endereço de e-mail

### 3.3. Associação entre identidade e `client_id`

Após validar o ID Token, o servidor cria:

```text
client_id = UUIDv4  # identificador interno do cliente na sessão do TP3
google_sub = ID único do usuário Google
email = email verificado
```

E registra na tabela de sessões.

### 3.4. Autorização

O servidor pode aplicar políticas como:

- bloquear usuários específicos
- permitir apenas domínios autorizados
- limitar número de conexões por usuário

---

## 4. Integração com o Protocolo do TP3

### 4.1. Ordem dos eventos

1. Cliente → Servidor: Conexão TLS
2. Cliente → Servidor: ID Token Google
3. Servidor → Cliente: OK (usuário autenticado)
4. Cliente → Servidor: `client_id + pk_C` (handshake TP3)
5. Servidor → Cliente: `pk_S + assinatura + salt_srv`
6. Servidor → Clientes: distribuição de chaves públicas
7. Clientes: derivação E2E via ECDHE + HKDF

### 4.2. O que muda

- O handshake ECDHE continua igual
- O servidor continua relay
- O servidor continua incapaz de decifrar mensagens

### 4.3. O que NÃO muda

- O modelo E2E
- O uso de AES‑128‑GCM
- O uso de `seq_no` e nonce
- O anti‑replay

---

## 5. Estrutura de Dados Atualizada

### 5.1. Servidor

```python
sessions = {
   client_id: {
      "writer": StreamWriter,
      "public_key": pk_C,
      "google_sub": "...",
      "email": "...",
      "seq_recv": -1,
      "seq_send": 0,
      "salt": salt_srv
   }
}
```

### 5.2. Cliente

O cliente agora armazena:

```python
auth = {
   "id_token": "...",
   "email": "...",
   "google_sub": "..."
}
```

---

## 6. Requisitos de Implementação

### 6.1. TLS

- TLS 1.3 obrigatório
- Certificado X.509 válido emitido por Let's Encrypt
- Verificação de hostname no cliente usando a cadeia de confiança da AC
- Cipher suite recomendada: AES‑GCM

### 6.2. OAuth 2.0 / OIDC

- Fluxo: Authorization Code + PKCE
- Escopos recomendados: openid email profile
- Validação completa do ID Token
- Uso das JWKS do Google
- Verificação de `iss`, `aud`, `exp`, `iat`, e `nonce` (se usado)
- Verificação de `email_verified` antes de confiar no e-mail

### 6.3. E2E (herdado do TP3)

- X25519
- HKDF‑SHA256
- AES‑128‑GCM
- `Nonce = IV_base || seq_no`

---

## 7. Demonstração Prática (Apresentação)

- Login Google no cliente
- Conexão TLS com o servidor
- Handshake ECDHE dentro do túnel TLS
- Troca de mensagens E2E
- Mostrar que:
  - servidor não consegue decifrar
  - TLS protege metadados
  - usuário não autenticado é rejeitado

---

## 8. Critérios de Avaliação

- Implementação correta do TLS: 25%
- Implementação correta do OAuth 2.0 / OIDC: 35%
- Integração com o protocolo do TP3: 25%
- Demonstração prática: 15%

---

## 9. Conclusão

O TP4 adiciona duas camadas essenciais de segurança:

- TLS protege o transporte
- OIDC garante identidade real dos usuários

Tudo isso sem comprometer o modelo E2E do TP3, resultando em um sistema de mensageria moderno, robusto e alinhado com práticas reais de segurança.
