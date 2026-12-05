import asyncio
import json
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

from src.client import connection, google_auth
from src.common.framing import escrever_quadro
from src.common.protocol import codificar_mensagem
from src.server.token_validator import ErroToken, ValidadorToken
from src.server.main import iniciar_servidor
from src.server.sessions import RegistroSessoes

AUD = 'teste.apps.googleusercontent.com'


@pytest.mark.parametrize('alterar', [
    {}, {'exp': 1}, {'aud': 'outra-aplicacao'}, {'iss': 'https://impostor.example'},
    {'iat': 1}, {'iat': int(time.time()) + 600}, {'iat': True}, {'sub': ''}, {'sub': None},
    {'email_verified': False}, {'email_verified': 'true'}, {'email': ''},
    {'nonce': ''}, {'nonce': 'outro'}, {'azp': 'outro'},
    {'aud': [AUD, 'outro']},
])
def testar_validacao_claims(token_oidc, alterar):
    validador = ValidadorToken(AUD)
    token = token_oidc('nonce-correto', **alterar)
    if alterar:
        with pytest.raises(ErroToken):
            validador.validar(token, 'nonce-correto')
    else:
        assert validador.validar(token, 'nonce-correto') == {'sub': 'usuario-teste', 'email': 'teste@example.com'}


@pytest.mark.parametrize('campo', ['sub', 'nonce', 'exp', 'iat', 'email'])
def testar_claim_obrigatoria_ausente(token_oidc, chave_oidc, campo):
    claims = jwt.decode(token_oidc('nonce'), chave_oidc.public_key(), algorithms=['RS256'], audience=AUD)
    del claims[campo]
    token = jwt.encode(claims, chave_oidc, algorithm='RS256', headers={'kid': 'teste'})
    with pytest.raises(ErroToken):
        ValidadorToken(AUD).validar(token, 'nonce')


@pytest.mark.parametrize('tipo', ['assinatura', 'access_token', 'algoritmo'])
def testar_token_invalido(token_oidc, tipo):
    token = token_oidc('nonce')
    if tipo == 'assinatura':
        claims = {'iss': 'https://accounts.google.com', 'aud': AUD}
        token = jwt.encode(claims, rsa.generate_private_key(public_exponent=65537, key_size=2048),
                           algorithm='RS256', headers={'kid': 'teste'})
    elif tipo == 'access_token':
        token = 'access-token-nao-e-id-token'
    else:
        token = jwt.encode({'sub': 'usuario'}, 'segredo-apenas-de-teste-com-32-bytes', algorithm='HS256', headers={'kid': 'teste'})
    with pytest.raises(ErroToken):
        ValidadorToken(AUD).validar(token, 'nonce')


def testar_jwks_cache_e_falha_fechada(token_oidc, monkeypatch):
    import src.server.token_validator as modulo
    original = modulo.requests.get
    chamadas = []
    def obter(*args, **kwargs):
        chamadas.append((args, kwargs))
        return original(*args, **kwargs)
    monkeypatch.setattr(modulo.requests, 'get', obter)
    validador = ValidadorToken(AUD)
    for _ in range(2):
        validador.validar(token_oidc('nonce'), 'nonce')
    assert len(chamadas) == 1 and chamadas[0][1]['timeout'] == 5
    assert chamadas[0][0] == ('https://www.googleapis.com/oauth2/v3/certs',)
    validador._validade = 0
    def falhar(*a, **kw):
        raise requests.Timeout('não deve aparecer nos logs')
    monkeypatch.setattr(modulo.requests, 'get', falhar)
    with pytest.raises(ErroToken, match='validação indisponível'):
        validador.validar(token_oidc('nonce'), 'nonce')


@pytest.mark.asyncio
@pytest.mark.parametrize('tipo', ['REGISTER', 'token_invalido', 'nonce_reutilizado', 'uuid_incorreto'])
async def testar_autenticacao_obrigatoria_e_etapas(tipo, token_oidc):
    sessoes = RegistroSessoes()
    servidor = await iniciar_servidor(porta=0, sessoes=sessoes)
    porta = servidor.sockets[0].getsockname()[1]
    leitor, escritor = await connection.conectar(porta=porta)
    try:
        desafio = await connection.receber_mensagem(leitor)
        assert desafio['type'] == 'AUTH_CHALLENGE'
        if tipo == 'REGISTER':
            mensagem = {'type': 'REGISTER'}
        else:
            nonce = 'outra-conexao' if tipo == 'nonce_reutilizado' else desafio['nonce']
            mensagem = {'type': 'GOOGLE_AUTH', 'id_token': 'invalido' if tipo == 'token_invalido' else token_oidc(nonce)}
        await escrever_quadro(escritor, codificar_mensagem(mensagem))
        if tipo == 'uuid_incorreto':
            resposta = await connection.receber_mensagem(leitor)
            assert resposta['type'] == 'AUTH_OK'
            from uuid import uuid4
            await connection.registrar(escritor, str(uuid4()), bytes(32))
        assert await asyncio.wait_for(leitor.read(), 2) == b''
        assert sessoes.listar_clientes() == []
    finally:
        await connection.fechar(escritor)
        servidor.close()
        await servidor.wait_closed()


@pytest.mark.asyncio
async def testar_limite_inclui_conexoes_aguardando_login():
    sessoes = RegistroSessoes(limite=1)
    servidor = await iniciar_servidor(porta=0, sessoes=sessoes)
    porta = servidor.sockets[0].getsockname()[1]
    a, wa = await connection.conectar(porta=porta)
    b, wb = await connection.conectar(porta=porta)
    try:
        assert (await connection.receber_mensagem(a))['type'] == 'AUTH_CHALLENGE'
        assert await asyncio.wait_for(b.read(), 1) == b''
        assert sessoes.conexoes == 1 and not sessoes.listar_clientes()
    finally:
        await connection.fechar(wa)
        await connection.fechar(wb)
        servidor.close()
        await servidor.wait_closed()


@pytest.fixture
def credenciais_oauth(tmp_path):
    p = tmp_path / 'oauth.json'
    p.write_text(json.dumps({'installed': {'client_id': AUD, 'client_secret': 'segredo-apenas-de-teste',
                                         'auth_uri': 'https://accounts.google.com/o/oauth2/auth',
                                         'token_uri': 'https://oauth2.googleapis.com/token',
                                         'redirect_uris': ['http://localhost']}}))
    return p


@pytest.mark.parametrize('caso', ['sucesso', 'state_incorreto', 'cancelamento', 'sem_id_token'])
def testar_oauth_pkce_state_nonce_callback(credenciais_oauth, monkeypatch, caso):
    fluxo = google_auth.carregar_fluxo(credenciais_oauth)
    original = requests.sessions.Session.send
    respostas_callback = []
    capturados = {}
    def enviar(sessao, req, **kwargs):
        if req.url.startswith('http://127.0.0.1'):
            return original(sessao, req, **kwargs)
        capturados['troca'] = parse_qs(req.body)
        resposta = requests.Response()
        resposta.status_code = 200
        resposta.request = req
        dados = {'access_token': 'access-de-teste', 'token_type': 'Bearer', 'expires_in': 3600}
        if caso != 'sem_id_token':
            dados['id_token'] = 'id-token-de-teste'
        resposta._content = json.dumps(dados).encode()
        resposta.headers['Content-Type'] = 'application/json'
        return resposta
    monkeypatch.setattr(requests.sessions.Session, 'send', enviar)
    def navegador(url):
        query = parse_qs(urlsplit(url).query)
        capturados.update(query)
        callback = query['redirect_uri'][0] + '?' + urlencode({
            'state': 'incorreto' if caso == 'state_incorreto' else query['state'][0],
            **({'error': 'access_denied'} if caso == 'cancelamento' else {'code': 'codigo-de-teste'}),
        })
        t = threading.Thread(target=lambda: respostas_callback.append(requests.Session().get(callback, timeout=2)))
        t.start()
        return True
    monkeypatch.setattr(google_auth.webbrowser, 'open', navegador)
    if caso == 'sucesso':
        assert google_auth.obter_token(fluxo, 'nonce-da-conexao', 2, threading.Event()) == 'id-token-de-teste'
        verifier = capturados['troca']['code_verifier'][0]
        assert len(verifier) == 128
        import base64
        import hashlib
        assert capturados['code_challenge'] == [base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')]
    else:
        with pytest.raises(google_auth.ErroAutenticacao):
            google_auth.obter_token(fluxo, 'nonce-da-conexao', 2, threading.Event())
    assert capturados['nonce'] == ['nonce-da-conexao']
    assert capturados['code_challenge_method'] == ['S256']
    assert capturados['state'] and capturados['code_challenge']
    assert capturados['access_type'] == ['online'] and capturados['prompt'] == ['select_account']
    assert urlsplit(capturados['redirect_uri'][0]).hostname == '127.0.0.1'
    # O callback foi encerrado mesmo quando a autenticação falhou.
    with pytest.raises(requests.ConnectionError):
        requests.Session().get(capturados['redirect_uri'][0], timeout=1)


def testar_oauth_timeout(credenciais_oauth, monkeypatch):
    monkeypatch.setattr(google_auth.webbrowser, 'open', lambda url: True)
    with pytest.raises(google_auth.ErroAutenticacao, match='prazo'):
        google_auth.obter_token(google_auth.carregar_fluxo(credenciais_oauth), 'nonce', 0.01, threading.Event())


@pytest.mark.asyncio
async def testar_reuso_token_em_outra_conexao(token_oidc):
    sessoes = RegistroSessoes()
    servidor = await iniciar_servidor(porta=0, sessoes=sessoes)
    porta = servidor.sockets[0].getsockname()[1]
    a, wa = await connection.conectar(porta=porta)
    b, wb = await connection.conectar(porta=porta)
    try:
        primeiro = await connection.receber_mensagem(a)
        segundo = await connection.receber_mensagem(b)
        assert primeiro['nonce'] != segundo['nonce']
        mensagem = codificar_mensagem({'type': 'GOOGLE_AUTH', 'id_token': token_oidc(primeiro['nonce'])})
        await escrever_quadro(wa, mensagem)
        assert (await connection.receber_mensagem(a))['type'] == 'AUTH_OK'
        await escrever_quadro(wb, mensagem)
        assert await asyncio.wait_for(b.read(), 1) == b''
        assert not sessoes.listar_clientes()
    finally:
        await connection.fechar(wa)
        await connection.fechar(wb)
        servidor.close()
        await servidor.wait_closed()


@pytest.mark.asyncio
async def testar_sessao_guarda_apenas_identidade_validada(capsys):
    from src.client.messaging import Cliente
    sessoes = RegistroSessoes()
    servidor = await iniciar_servidor(porta=0, sessoes=sessoes)
    cliente = Cliente()
    try:
        await cliente.conectar(porta=servidor.sockets[0].getsockname()[1])
        sessao = sessoes.obter_cliente(cliente.id_cliente)
        assert sessao.identidade == cliente.identidade == {'sub': 'usuario-teste', 'email': 'teste@example.com'}
        assert 'id_token' not in vars(sessao)
        assert 'eyJ' not in capsys.readouterr().out
    finally:
        await cliente.fechar()
        servidor.close()
        await servidor.wait_closed()


def testar_pkce_state_novos_por_tentativa(credenciais_oauth):
    tentativas = []
    for _ in range(2):
        fluxo = google_auth.carregar_fluxo(credenciais_oauth)
        fluxo.redirect_uri = 'http://127.0.0.1:12345/'
        url, state = fluxo.authorization_url(nonce='nonce', access_type='online')
        tentativas.append((state, fluxo.code_verifier))
    assert tentativas[0][0] != tentativas[1][0]
    assert tentativas[0][1] != tentativas[1][1]


@pytest.mark.asyncio
async def testar_cancelamento_async_fecha_callback(credenciais_oauth, monkeypatch):
    aberto = threading.Event()
    def navegador(url):
        aberto.set()
        return True
    monkeypatch.setattr(google_auth.webbrowser, 'open', navegador)
    tarefa = asyncio.create_task(google_auth.autenticar(credenciais_oauth, 'nonce', 180))
    assert await asyncio.to_thread(aberto.wait, 2)
    tarefa.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(tarefa, 2)
