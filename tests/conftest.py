"""Identidade temporária de testes; a produção nunca usa confiança automática."""

import ipaddress
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.client import connection
from src.common.framing import escrever_quadro
from src.common.protocol import codificar_mensagem
from src.crypto.handshake import validar_handshake
from src.crypto.identity import gerar_identidade
from src.crypto.key_derivation import gerar_par_efemero
from src.common.tls import CAMINHO_CERTIFICADO_TLS, CAMINHO_CHAVE_TLS


@pytest.fixture(scope="session")
def emitir_certificado_tls(tmp_path_factory):
    def emitir(expirado=False):
        pasta = tmp_path_factory.mktemp("tls")
        agora = datetime.now(timezone.utc)

        def criar_ca(nome, emissor=None, chave_emissora=None, profundidade=1):
            chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            sujeito = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome)])
            certificado = (
                x509.CertificateBuilder().subject_name(sujeito)
                .issuer_name(emissor.subject if emissor else sujeito).public_key(chave.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(agora - timedelta(days=1)).not_valid_after(agora + timedelta(days=7))
                .add_extension(x509.BasicConstraints(ca=True, path_length=profundidade), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ), critical=True)
                .sign(chave_emissora or chave, hashes.SHA256())
            )
            return chave, certificado

        chave_raiz, raiz = criar_ca("CA raiz de teste")
        chave_intermediaria, intermediaria = criar_ca("CA intermediária de teste", raiz, chave_raiz, 0)
        chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        certificado = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(intermediaria.subject).public_key(chave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(agora - timedelta(days=2))
            .not_valid_after(agora - timedelta(days=1) if expirado else agora + timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(chave_intermediaria, hashes.SHA256())
        )
        arquivos = {"ca": pasta / "ca.pem", "certificado": pasta / "fullchain.pem", "chave": pasta / "privkey.pem"}
        arquivos["ca"].write_bytes(raiz.public_bytes(serialization.Encoding.PEM))
        arquivos["certificado"].write_bytes(certificado.public_bytes(serialization.Encoding.PEM)
                                           + intermediaria.public_bytes(serialization.Encoding.PEM))
        arquivos["chave"].touch(mode=0o600)
        arquivos["chave"].write_bytes(chave.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        return arquivos
    return emitir


@pytest.fixture(scope="session")
def certificados_tls(emitir_certificado_tls):
    return emitir_certificado_tls()


@pytest.fixture(autouse=True)
def provisionar_tls_de_teste(monkeypatch, certificados_tls):
    import src.server.main as servidor
    criar_servidor = servidor.criar_contexto_servidor
    criar_cliente = connection.criar_contexto_cliente

    def contexto_servidor(certificado, chave):
        return criar_servidor(
            certificados_tls["certificado"] if certificado == CAMINHO_CERTIFICADO_TLS else certificado,
            certificados_tls["chave"] if chave == CAMINHO_CHAVE_TLS else chave,
        )

    monkeypatch.setattr(servidor, "criar_contexto_servidor", contexto_servidor)
    monkeypatch.setattr(connection, "criar_contexto_cliente",
                        lambda ca=None: criar_cliente(certificados_tls["ca"] if ca is None else ca))


@pytest.fixture(scope="session")
def identidade_teste():
    return gerar_identidade(tamanho_rsa=2048)


@pytest.fixture(autouse=True)
def provisionar_identidade_de_teste(monkeypatch, identidade_teste):
    import src.server.main as servidor
    import src.client.messaging as cliente
    carregar_original = cliente.carregar_certificado_confiavel
    monkeypatch.setattr(servidor, "carregar_identidade", lambda: identidade_teste)
    monkeypatch.setattr(cliente, "carregar_certificado_confiavel",
                        lambda caminho=None: carregar_original(caminho) if caminho is not None else identidade_teste.certificado)


@pytest.fixture
def registrar_cliente_autenticado(identidade_teste, autenticar_conexao):
    async def registrar(leitor, escritor, id_cliente=None):
        id_cliente = await autenticar_conexao(leitor, escritor)
        privada, publica = gerar_par_efemero()
        await connection.registrar(escritor, id_cliente, publica)
        resposta = await connection.receber_mensagem(leitor)
        _, canal = validar_handshake(resposta, identidade_teste.certificado, privada, publica, id_cliente)
        await escrever_quadro(escritor, codificar_mensagem(canal.empacotar({"type": "READY"})))
        return canal, publica, id_cliente
    return registrar


@pytest.fixture(scope='session')
def chave_oidc():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def token_oidc(chave_oidc):
    import jwt
    import time
    def emitir(nonce_esperado, **mudancas):
        claims = {'iss': 'https://accounts.google.com', 'aud': 'teste.apps.googleusercontent.com',
                  'sub': 'usuario-teste', 'email': 'teste@example.com', 'email_verified': True,
                  'iat': int(time.time()), 'exp': int(time.time()) + 300, 'nonce': nonce_esperado}
        claims.update(mudancas)
        return jwt.encode(claims, chave_oidc, algorithm='RS256', headers={'kid': 'teste'})
    return emitir


@pytest.fixture(autouse=True)
def provisionar_oidc(monkeypatch, chave_oidc, token_oidc):
    import json
    import jwt
    import src.server.token_validator as validador
    import src.client.messaging as cliente
    monkeypatch.setenv('GOOGLE_CLIENT_ID', 'teste.apps.googleusercontent.com')
    class Resposta:
        headers = {'Cache-Control': 'public, max-age=3600'}
        def raise_for_status(self):
            pass
        def json(self):
            chave = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(chave_oidc.public_key()))
            return {'keys': [{**chave, 'kid': 'teste', 'alg': 'RS256'}]}
    monkeypatch.setattr(validador.requests, 'get', lambda *a, **kw: Resposta())
    monkeypatch.setattr(cliente, 'carregar_fluxo', lambda caminho: None)
    async def login(caminho, nonce, tempo):
        return token_oidc(nonce)
    monkeypatch.setattr(cliente, 'autenticar', login)


@pytest.fixture
def autenticar_conexao(token_oidc):
    async def autenticar(leitor, escritor):
        desafio = await connection.receber_mensagem(leitor)
        assert desafio['type'] == 'AUTH_CHALLENGE'
        await escrever_quadro(escritor, codificar_mensagem({'type': 'GOOGLE_AUTH', 'id_token': token_oidc(desafio['nonce'])}))
        resposta = await connection.receber_mensagem(leitor)
        assert resposta['type'] == 'AUTH_OK'
        return resposta['client_id']
    return autenticar
