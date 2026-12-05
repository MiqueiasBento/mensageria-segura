import asyncio
import logging
import threading
import time
import webbrowser
from wsgiref.simple_server import WSGIRequestHandler, make_server
from wsgiref.util import request_uri

from google_auth_oauthlib.flow import InstalledAppFlow

SCOPES = ['openid', 'https://www.googleapis.com/auth/userinfo.email',
          'https://www.googleapis.com/auth/userinfo.profile']


class ErroAutenticacao(ValueError):
    pass


class CallbackSilencioso(WSGIRequestHandler):
    def log_message(self, formato, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(1)


def carregar_fluxo(caminho):
    try:
        fluxo = InstalledAppFlow.from_client_secrets_file(
            caminho, scopes=SCOPES, autogenerate_code_verifier=True,
        )
        if fluxo.client_type != 'installed':
            raise ValueError()
        return fluxo
    except Exception:
        raise ErroAutenticacao('Configure um arquivo OAuth Desktop válido em --oauth-credenciais') from None


def obter_token(fluxo, nonce, tempo, cancelar):
    for nome in ('google_auth_oauthlib', 'requests_oauthlib', 'oauthlib'):
        logger = logging.getLogger(nome)
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
    resposta = []

    def callback(environ, iniciar):
        resposta.append(request_uri(environ))
        iniciar('200 OK', [('Content-Type', 'text/plain; charset=utf-8')])
        return ['Retorne ao terminal para conferir a autenticação.'.encode()]

    try:
        with make_server('127.0.0.1', 0, callback, handler_class=CallbackSilencioso) as servidor:
            fluxo.redirect_uri = f'http://127.0.0.1:{servidor.server_port}/'
            url, _ = fluxo.authorization_url(nonce=nonce, prompt='select_account', access_type='online')
            if not webbrowser.open(url):
                raise ErroAutenticacao('Não foi possível abrir o navegador')
            servidor.timeout = 0.25
            fim = time.monotonic() + tempo
            while not resposta and not cancelar.is_set() and time.monotonic() < fim:
                servidor.handle_request()
            if not resposta or cancelar.is_set():
                raise ErroAutenticacao('Autenticação cancelada ou prazo esgotado')
            # O callback é loopback HTTP; oauthlib exige HTTPS ao analisar a resposta.
            fluxo.fetch_token(authorization_response=resposta[0].replace('http://', 'https://', 1), timeout=5)
            token = fluxo.credentials.id_token
            if not isinstance(token, str) or not token:
                raise ErroAutenticacao('Google não retornou um ID Token')
            return token
    except ErroAutenticacao:
        raise
    except Exception:
        raise ErroAutenticacao('Falha na autenticação Google') from None


async def autenticar(caminho, nonce, tempo=180):
    fluxo = carregar_fluxo(caminho)
    cancelar = threading.Event()
    tarefa = asyncio.create_task(asyncio.to_thread(obter_token, fluxo, nonce, tempo, cancelar))
    try:
        return await asyncio.shield(tarefa)
    finally:
        cancelar.set()
        if not tarefa.done():
            try:
                await tarefa
            except Exception:
                pass
