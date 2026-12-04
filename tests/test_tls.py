import asyncio
import ssl
from contextlib import asynccontextmanager

import pytest
from cryptography.hazmat.primitives import serialization

from src.client import connection
from src.client.messaging import Cliente
from src.common.tls import criar_contexto_cliente, criar_contexto_servidor
from src.server.main import iniciar_servidor
from src.server.sessions import RegistroSessoes


@asynccontextmanager
async def servidor_tls(certificados=None):
    sessoes = RegistroSessoes()
    opcoes = {} if certificados is None else {
        "certificado_tls": certificados["certificado"], "chave_tls": certificados["chave"],
    }
    servidor = await iniciar_servidor(porta=0, sessoes=sessoes, **opcoes)
    try:
        yield servidor.sockets[0].getsockname()[1], sessoes
    finally:
        for sessao in sessoes.listar_clientes():
            sessao.escritor.close()
        servidor.close()
        await servidor.wait_closed()


def testar_contextos_exigem_tls13_e_validacao(certificados_tls):
    cliente = criar_contexto_cliente()
    servidor = criar_contexto_servidor(certificados_tls["certificado"], certificados_tls["chave"])
    for contexto in (cliente, servidor):
        assert contexto.minimum_version == contexto.maximum_version == ssl.TLSVersion.TLSv1_3
    assert cliente.verify_mode == ssl.CERT_REQUIRED
    assert cliente.check_hostname is True


@pytest.mark.asyncio
async def testar_tls13_cadeia_intermediaria_e_hostname_separado(certificados_tls, capsys):
    async with servidor_tls() as (porta, sessoes):
        leitor, escritor = await connection.conectar(
            "127.0.0.1", porta, hostname_tls="localhost", ca_tls=certificados_tls["ca"]
        )
        try:
            tls = escritor.get_extra_info("ssl_object")
            assert tls.version() == "TLSv1.3"
            assert tls.cipher()[0] in {
                "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
            }
            assert sessoes.listar_clientes() == []
            assert "Conexão segura: TLSv1.3 cipher=" in capsys.readouterr().out
        finally:
            await connection.fechar(escritor)


@pytest.mark.asyncio
async def testar_tls12_e_rejeitado(certificados_tls):
    contexto = ssl.create_default_context(cafile=certificados_tls["ca"])
    contexto.minimum_version = contexto.maximum_version = ssl.TLSVersion.TLSv1_2
    async with servidor_tls() as (porta, sessoes):
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await asyncio.wait_for(asyncio.open_connection(
                "127.0.0.1", porta, ssl=contexto, server_hostname="localhost", ssl_handshake_timeout=1,
            ), 2)
        assert sessoes.listar_clientes() == []


@pytest.mark.asyncio
async def testar_tcp_sem_tls_e_rejeitado():
    async with servidor_tls() as (porta, sessoes):
        leitor, escritor = await asyncio.open_connection("127.0.0.1", porta)
        try:
            escritor.write(b'\x00\x00\x00\x13{"type":"REGISTER"}')
            await escritor.drain()
            try:
                assert await asyncio.wait_for(leitor.read(), 2) == b""
            except ConnectionError:
                pass
            assert sessoes.listar_clientes() == []
        finally:
            await connection.fechar(escritor)


@pytest.mark.asyncio
async def testar_ca_desconhecida_e_rejeitada(emitir_certificado_tls):
    outra_ca = emitir_certificado_tls()["ca"]
    async with servidor_tls() as (porta, sessoes):
        with pytest.raises(ssl.SSLCertVerificationError):
            await connection.conectar(porta=porta, ca_tls=outra_ca)
        assert sessoes.listar_clientes() == []


@pytest.mark.asyncio
async def testar_confianca_padrao_nao_aceita_ca_local():
    async with servidor_tls() as (porta, _):
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection("127.0.0.1", porta, ssl=criar_contexto_cliente(),
                                          server_hostname="localhost", ssl_handshake_timeout=1)


@pytest.mark.asyncio
async def testar_hostname_incompativel_e_rejeitado(certificados_tls):
    async with servidor_tls() as (porta, sessoes):
        with pytest.raises(ssl.SSLCertVerificationError, match="[Hh]ostname mismatch"):
            await connection.conectar(porta=porta, hostname_tls="outro.example", ca_tls=certificados_tls["ca"])
        assert sessoes.listar_clientes() == []


@pytest.mark.asyncio
async def testar_certificado_expirado_e_rejeitado(emitir_certificado_tls):
    certificados = emitir_certificado_tls(expirado=True)
    async with servidor_tls(certificados) as (porta, sessoes):
        with pytest.raises(ssl.SSLCertVerificationError, match="expired"):
            await connection.conectar(porta=porta, ca_tls=certificados["ca"])
        assert sessoes.listar_clientes() == []


@pytest.mark.asyncio
async def testar_cadeia_sem_intermediaria_e_rejeitada(certificados_tls, tmp_path):
    incompleta = tmp_path / "servidor.pem"
    pem = certificados_tls["certificado"].read_bytes()
    incompleta.write_bytes(pem.split(b"-----END CERTIFICATE-----", 1)[0] + b"-----END CERTIFICATE-----\n")
    certificados = {**certificados_tls, "certificado": incompleta}
    async with servidor_tls(certificados) as (porta, _):
        with pytest.raises(ssl.SSLCertVerificationError):
            await connection.conectar(porta=porta, ca_tls=certificados_tls["ca"])


@pytest.mark.asyncio
@pytest.mark.parametrize("falha", [
    "certificado_ausente", "chave_ausente", "pem_invalido", "chave_incompativel",
    "chave_invalida", "chave_com_senha",
])
async def testar_configuracao_invalida_impede_inicializacao(falha, certificados_tls, emitir_certificado_tls,
                                                           tmp_path, monkeypatch):
    certificado, chave = certificados_tls["certificado"], certificados_tls["chave"]
    if falha == "certificado_ausente":
        certificado = tmp_path / "ausente.pem"
    elif falha == "chave_ausente":
        chave = tmp_path / "ausente.key"
    elif falha == "pem_invalido":
        certificado = tmp_path / "invalido.pem"
        certificado.write_text("certificado inválido")
    elif falha == "chave_incompativel":
        chave = emitir_certificado_tls()["chave"]
    elif falha == "chave_invalida":
        chave = tmp_path / "invalida.key"
        chave.write_text("chave inválida")
    else:
        privada = serialization.load_pem_private_key(chave.read_bytes(), password=None)
        chave = tmp_path / "cifrada.key"
        chave.write_bytes(privada.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"senha-apenas-de-teste"),
        ))

    async def nao_deve_abrir_porta(*args, **kwargs):
        pytest.fail("a configuração deve ser validada antes de abrir a porta")

    monkeypatch.setattr(asyncio, "start_server", nao_deve_abrir_porta)
    with pytest.raises(ValueError, match="Configuração TLS inválida"):
        await iniciar_servidor(porta=0, certificado_tls=certificado, chave_tls=chave)


@pytest.mark.asyncio
async def testar_handshake_tls_abandonado_expira(monkeypatch):
    import src.server.main as servidor
    monkeypatch.setattr(servidor, "TEMPO_HANDSHAKE_TLS", 0.05)
    async with servidor_tls() as (porta, sessoes):
        leitor, escritor = await asyncio.open_connection("127.0.0.1", porta)
        try:
            assert await asyncio.wait_for(leitor.read(), 1) == b""
            assert sessoes.listar_clientes() == []
        finally:
            await connection.fechar(escritor)


@pytest.mark.asyncio
async def testar_cliente_limita_handshake_e_nao_faz_fallback(monkeypatch):
    monkeypatch.setattr(connection, "TEMPO_HANDSHAKE_TLS", 0.05)
    recebidos = []
    encerrado = asyncio.Event()

    async def servidor_sem_tls(leitor, escritor):
        try:
            recebidos.append(await leitor.read())
        finally:
            escritor.close()
            await escritor.wait_closed()
            encerrado.set()

    servidor = await asyncio.start_server(servidor_sem_tls, "127.0.0.1", 0)
    try:
        with pytest.raises((TimeoutError, ConnectionAbortedError)):
            await connection.conectar(porta=servidor.sockets[0].getsockname()[1])
        await asyncio.wait_for(encerrado.wait(), 1)
        assert len(recebidos) == 1
        assert b"REGISTER" not in recebidos[0]
    finally:
        servidor.close()
        await servidor.wait_closed()


@pytest.mark.asyncio
async def testar_handshake_tp3_e_mensagens_e2e_em_tls(certificados_tls, capsys):
    alice, bob = Cliente(), Cliente()
    tarefas = []
    async with servidor_tls() as (porta, sessoes):
        try:
            for cliente in (alice, bob):
                await cliente.conectar(porta=porta, hostname_tls="localhost", ca_tls=certificados_tls["ca"])
                assert cliente._canal is not None
                assert cliente._escritor.get_extra_info("ssl_object").version() == "TLSv1.3"
                tarefas.append(asyncio.create_task(cliente.escutar()))
            entrou = await asyncio.wait_for(alice.eventos.get(), 1)
            assert (entrou.tipo, entrou.id_peer) == ("entrou", bob.id_cliente)
            assert {sessao.id_cliente for sessao in sessoes.listar_clientes()} == {alice.id_cliente, bob.id_cliente}
            for sessao in sessoes.listar_clientes():
                assert sessao.escritor.get_extra_info("ssl_object").version() == "TLSv1.3"
            for remetente, destinatario in ((alice, bob), (bob, alice)):
                quadro = await remetente.enviar_texto(destinatario.id_cliente, "mensagem privada")
                assert b"mensagem privada" not in quadro
                evento = await asyncio.wait_for(destinatario.eventos.get(), 1)
                assert (evento.tipo, evento.id_peer, evento.texto) == ("mensagem", remetente.id_cliente, "mensagem privada")
            logs = capsys.readouterr().out
            assert f"Sessão autenticada: {alice.id_cliente}" in logs
            assert "mensagem privada" not in logs
        finally:
            await alice.fechar()
            await bob.fechar()
            await asyncio.gather(*tarefas)
