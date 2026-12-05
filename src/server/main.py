"""Execute com: python -m src.server.main."""

import argparse
import asyncio
import os
from functools import partial

from src.common.tls import (
    CAMINHO_CERTIFICADO_TLS, CAMINHO_CHAVE_TLS, TEMPO_HANDSHAKE_TLS,
    TEMPO_ENCERRAMENTO_TLS, criar_contexto_servidor,
)
from src.crypto.identity import CAMINHO_CERTIFICADO, CAMINHO_CHAVE, carregar_identidade
from src.server.connection import atender_cliente
from src.server.sessions import RegistroSessoes
from src.server.token_validator import ValidadorToken

ENDERECO = "127.0.0.1"
PORTA = 8000


async def iniciar_servidor(endereco_servidor=ENDERECO, porta=PORTA, sessoes=None, identidade=None,
                           *, certificado_tls=CAMINHO_CERTIFICADO_TLS, chave_tls=CAMINHO_CHAVE_TLS,
                           oauth_client_id=None, tempo_auth=180):
    contexto = criar_contexto_servidor(certificado_tls, chave_tls)
    if not 10 <= tempo_auth <= 600:
        raise ValueError("Prazo de autenticação deve estar entre 10 e 600 segundos")
    validador = ValidadorToken(oauth_client_id or os.environ.get('GOOGLE_CLIENT_ID'))
    registro = sessoes if sessoes is not None else RegistroSessoes()
    identidade = identidade if identidade is not None else carregar_identidade()
    salt = os.urandom(16)  # Comum aos pares desta execução; nunca é constante no código.
    return await asyncio.start_server(
        partial(atender_cliente, sessoes=registro, identidade=identidade, salt=salt,
                validador=validador, tempo_auth=tempo_auth), endereco_servidor, porta,
        ssl=contexto, ssl_handshake_timeout=TEMPO_HANDSHAKE_TLS,
        ssl_shutdown_timeout=TEMPO_ENCERRAMENTO_TLS,
    )


async def principal(endereco=ENDERECO, porta=PORTA, identidade=None,
                    certificado_tls=CAMINHO_CERTIFICADO_TLS, chave_tls=CAMINHO_CHAVE_TLS, oauth_client_id=None, tempo_auth=180):
    servidor = await iniciar_servidor(endereco, porta, identidade=identidade,
                                      certificado_tls=certificado_tls, chave_tls=chave_tls,
                                      oauth_client_id=oauth_client_id, tempo_auth=tempo_auth)
    print(f"Servidor TLS 1.3 iniciado em {endereco}:{servidor.sockets[0].getsockname()[1]}")
    async with servidor:
        await servidor.serve_forever()


def executar():
    argumentos = argparse.ArgumentParser(description="Servidor de mensageria segura")
    argumentos.add_argument("--host", default=ENDERECO)
    argumentos.add_argument("--port", type=int, default=PORTA)
    argumentos.add_argument("--chave", default=str(CAMINHO_CHAVE))
    argumentos.add_argument("--certificado", default=str(CAMINHO_CERTIFICADO))
    argumentos.add_argument("--tls-certificado", default=str(CAMINHO_CERTIFICADO_TLS),
                            help="cadeia TLS PEM (fullchain.pem), separada do certificado RSA do TP3")
    argumentos.add_argument("--tls-chave", default=str(CAMINHO_CHAVE_TLS), help="chave privada TLS (privkey.pem)")
    argumentos.add_argument('--oauth-client-id', default=os.environ.get('GOOGLE_CLIENT_ID'))
    argumentos.add_argument('--auth-timeout', type=int, default=180)
    opcoes = argumentos.parse_args()
    try:
        identidade = carregar_identidade(opcoes.chave, opcoes.certificado)
        asyncio.run(principal(opcoes.host, opcoes.port, identidade, opcoes.tls_certificado, opcoes.tls_chave,
                              opcoes.oauth_client_id, opcoes.auth_timeout))
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as erro:
        argumentos.exit(1, f"Falha ao iniciar: {erro}. Confira os arquivos RSA do TP3 e a configuração TLS.\n")


if __name__ == "__main__":
    executar()
