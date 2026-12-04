import ssl
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
CAMINHO_CERTIFICADO_TLS = RAIZ / "certs/tls/fullchain.pem"
CAMINHO_CHAVE_TLS = RAIZ / "secrets/tls/privkey.pem"
TEMPO_HANDSHAKE_TLS = 10
TEMPO_ENCERRAMENTO_TLS = 5


def criar_contexto_servidor(certificado=CAMINHO_CERTIFICADO_TLS, chave=CAMINHO_CHAVE_TLS):
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    contexto.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        # Evita solicitação interativa de senha ao carregar uma chave incompatível com o provisionamento.
        contexto.load_cert_chain(certfile=certificado, keyfile=chave, password="")
    except (OSError, ValueError) as erro:
        raise ValueError(f"Configuração TLS inválida; confira --tls-certificado e --tls-chave: {erro}") from erro
    return contexto


def criar_contexto_cliente(ca=None):
    contexto = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if ca is not None:
        contexto.load_verify_locations(cafile=ca)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    contexto.maximum_version = ssl.TLSVersion.TLSv1_3
    return contexto
