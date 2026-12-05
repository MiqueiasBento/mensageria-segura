"""Mensageria E2E do cliente: junta a rede (connection.py) e o estado cripto (peers.py).

Fluxo:
    conectar() -> REGISTER -> [handshake] -> CLIENT_LIST -> escutar()
    enviar_texto()  : preparar_envio -> RELAY(payload = quadro E2E)
    RELAY recebido  : confere sender_id -> processar_recebimento -> evento "mensagem"

Politica de logs: nada aqui imprime chaves, Z, salt, nonce ou texto. O texto
decifrado so sai pelo evento "mensagem", que a interface mostra na tela do chat.
Rejeicoes geram o evento "rejeitada" apenas com o client_id e o motivo.
"""

import asyncio
import hashlib
import uuid
from dataclasses import dataclass

from src.client import connection
from src.client.google_auth import autenticar, carregar_fluxo
from src.client.peers import ErroMensagem, ErroReplay, criar_estado_peer, preparar_envio, processar_recebimento
from src.common.constants import TAMANHO_ID, TAMANHO_NONCE
from src.common.framing import ErroQuadro
from src.common.protocol import ErroProtocolo, decodificar_chave_publica, decodificar_conteudo, validar_id_cliente
from src.crypto.key_derivation import gerar_par_efemero
from src.crypto.identity import carregar_certificado_confiavel
from src.crypto.handshake import validar_handshake
from src.common.framing import escrever_quadro
from src.common.protocol import codificar_mensagem


class ErroCliente(Exception):
    pass


@dataclass(frozen=True)
class Evento:
    """tipo: "entrou" | "saiu" | "mensagem" | "rejeitada" | "erro" | "desconectado"."""
    tipo: str
    id_peer: str | None = None
    texto: str | None = None   # texto decifrado ("mensagem") ou motivo (demais tipos)


def impressao_digital(chave_publica):
    """Fingerprint curto (SHA-256) de uma chave publica: pode ir para tela/log."""
    return hashlib.sha256(chave_publica).hexdigest()[:16]


class Cliente:
    def __init__(self, id_cliente=None, certificado_confiavel=None):
        self.id_cliente = validar_id_cliente(id_cliente) if id_cliente else str(uuid.uuid4())
        self.id_bytes = uuid.UUID(self.id_cliente).bytes
        # A conexão renova este par, inclusive ao reutilizar a instância.
        self._chave_privada, self.chave_publica = gerar_par_efemero()
        self.identidade = None
        self._salt = None
        self._certificado_confiavel = certificado_confiavel
        self._canal = None
        self._escutando = False
        self._encerrando = False
        self.peers = {}               # client_id (texto) -> EstadoPeer
        self.eventos = asyncio.Queue()
        self._leitor = None
        self._escritor = None
        self._trava_envio = asyncio.Lock()

    def __repr__(self):
        return f"Cliente(id_cliente={self.id_cliente!r}, peers={len(self.peers)})"

    # ------------------------------------------------------------------ conexao

    async def conectar(self, endereco=connection.ENDERECO_PADRAO, porta=connection.PORTA_PADRAO,
                       *, hostname_tls=None, ca_tls=None, credenciais_oauth=None, tempo_auth=180):
        """Renova as chaves e exige handshake antes de aceitar o diretório."""
        if self._escutando or (self._escritor is not None and not self._escritor.is_closing()):
            raise ErroCliente("a conexão anterior ainda está ativa")
        self._chave_privada, self.chave_publica = gerar_par_efemero()
        self._encerrando = False
        self.peers.clear()
        while not self.eventos.empty():
            self.eventos.get_nowait()
        try:
            if not 10 <= tempo_auth <= 600:
                raise ErroCliente('Prazo de autenticação deve estar entre 10 e 600 segundos')
            carregar_fluxo(credenciais_oauth)
            self._leitor, self._escritor = await connection.conectar(
                endereco, porta, hostname_tls=hostname_tls, ca_tls=ca_tls
            )
            async with asyncio.timeout(tempo_auth):
                desafio = await connection.receber_mensagem(self._leitor)
                if not isinstance(desafio, dict) or desafio.get('type') != 'AUTH_CHALLENGE' or not isinstance(desafio.get('nonce'), str) or len(desafio['nonce']) < 32:
                    raise ErroCliente('Desafio de autenticação inválido')
                print('Aguardando autenticação Google no navegador.')
                token = await autenticar(credenciais_oauth, desafio['nonce'], tempo_auth)
                await escrever_quadro(self._escritor, codificar_mensagem({'type': 'GOOGLE_AUTH', 'id_token': token}))
                del token
                resposta = await connection.receber_mensagem(self._leitor)
                if not isinstance(resposta, dict) or resposta.get('type') != 'AUTH_OK':
                    raise ErroCliente('Autenticação Google recusada')
                self.id_cliente = validar_id_cliente(resposta.get('client_id'))
                self.id_bytes = uuid.UUID(self.id_cliente).bytes
                self.identidade = resposta.get('identity')
            async with asyncio.timeout(10):
                await connection.registrar(self._escritor, self.id_cliente, self.chave_publica)
                self._salt = await self._handshake()
                mensagem = await connection.receber_mensagem(self._leitor, self._canal)
                if mensagem is None or mensagem.get("type") != "CLIENT_LIST":
                    raise ErroCliente("esperado CLIENT_LIST após o handshake")
                clientes = mensagem.get("clients")
                if not isinstance(clientes, list):
                    raise ErroProtocolo("invalid CLIENT_LIST")
                for item in clientes:
                    if not isinstance(item, dict):
                        raise ErroProtocolo("invalid CLIENT_LIST entry")
                    self._adicionar_peer(item.get("client_id"), item.get("client_public_key"))
        except BaseException:
            await self.fechar()
            raise

    async def _handshake(self):
        certificado = self._certificado_confiavel
        if certificado is None:
            certificado = carregar_certificado_confiavel()
        elif not isinstance(certificado, bytes):
            certificado = carregar_certificado_confiavel(certificado)
        mensagem = await connection.receber_mensagem(self._leitor)
        salt, self._canal = validar_handshake(
            mensagem, certificado, self._chave_privada, self.chave_publica, self.id_cliente
        )
        await escrever_quadro(self._escritor, codificar_mensagem(self._canal.empacotar({"type": "READY"})))
        return salt

    async def fechar(self):
        self._encerrando = True
        if self._escritor is not None:
            await connection.fechar(self._escritor)
        self.peers.clear()
        self._salt = None
        self._canal = None
        self._chave_privada = None

    # ------------------------------------------------------------------ envio

    def resolver_peer(self, prefixo):
        """Encontra o client_id de um peer pelo id completo ou por um prefixo unico."""
        candidatos = [id_peer for id_peer in self.peers if id_peer.startswith(prefixo.lower())]
        if not prefixo or not candidatos:
            raise ErroCliente("unknown peer")
        if len(candidatos) > 1:
            raise ErroCliente("ambiguous peer prefix")
        return candidatos[0]

    async def enviar_texto(self, id_peer, texto):
        """Cifra o texto para o peer e envia pelo relay. Retorna o quadro E2E enviado."""
        if self._encerrando or self._canal is None:
            raise ErroCliente("cliente desconectado")
        estado = self.peers.get(id_peer)
        if estado is None:
            raise ErroCliente("unknown peer")
        dados = texto.encode("utf-8") if isinstance(texto, str) else texto
        async with self._trava_envio:
            quadro = preparar_envio(estado, self.id_bytes, dados)
            await connection.enviar_relay(self._escritor, id_peer, quadro, self._canal)
        return quadro

    # ------------------------------------------------------------------ recebimento

    async def escutar(self):
        """Le o socket ate o servidor fechar; publica os eventos em self.eventos.

        Um quadro TCP/JSON malformado vindo do servidor encerra a conexao com
        seguranca (evento "desconectado" com o motivo).
        """
        if self._escutando or self._canal is None:
            raise ErroCliente("escuta indisponível ou já iniciada")
        self._escutando = True
        leitor, canal = self._leitor, self._canal
        motivo = "server closed the connection"
        try:
            while not self._encerrando:
                mensagem = await connection.receber_mensagem(leitor, canal)
                if mensagem is None or self._encerrando:
                    break
                self.processar_mensagem(mensagem)
        except (ErroQuadro, ErroProtocolo, ErroCliente) as erro:
            motivo = f"protocol error: {erro}"
        except (ConnectionError, OSError, asyncio.IncompleteReadError) as erro:
            motivo = f"connection lost: {type(erro).__name__}"
        finally:
            await self.fechar()
            self._escutando = False
            self.eventos.put_nowait(Evento("desconectado", texto=motivo))

    def processar_mensagem(self, mensagem):
        """Trata uma mensagem de controle ja decodificada e publica o evento resultante."""
        tipo = mensagem.get("type")
        if tipo == "CLIENT_JOINED":
            id_peer = self._adicionar_peer(mensagem.get("client_id"), mensagem.get("client_public_key"))
            self.eventos.put_nowait(Evento("entrou", id_peer))
        elif tipo == "CLIENT_LEFT":
            id_peer = validar_id_cliente(mensagem.get("client_id"))
            if self.peers.pop(id_peer, None) is not None:
                self.eventos.put_nowait(Evento("saiu", id_peer))
        elif tipo == "RELAY":
            self._receber_relay(mensagem)
        elif tipo == "ERROR":
            # Erro nao fatal reportado pelo servidor (ex.: UNKNOWN_CLIENT); so codigo, sem segredos.
            self.eventos.put_nowait(Evento("erro", texto=str(mensagem.get("code", "UNKNOWN"))[:64]))
        else:
            raise ErroProtocolo("unexpected message type from server")

    def _adicionar_peer(self, id_peer, chave_publica_b64):
        id_peer = validar_id_cliente(id_peer)
        chave_publica = decodificar_chave_publica(chave_publica_b64)
        if id_peer == self.id_cliente:
            raise ErroProtocolo("server announced our own client_id")
        try:
            estado = criar_estado_peer(
                self._chave_privada, self.id_bytes, uuid.UUID(id_peer).bytes, chave_publica, self._salt
            )
        except ValueError as erro:   # ex.: chave X25519 de ordem baixa
            raise ErroProtocolo("invalid peer public key") from erro
        if id_peer in self.peers:
            raise ErroProtocolo("peer duplicado sem aviso de saída")
        # Peer novo: estado começa após a saída da sessão anterior.
        self.peers[id_peer] = estado
        return id_peer

    def _receber_relay(self, mensagem):
        id_remetente = None
        try:
            id_remetente = validar_id_cliente(mensagem.get("sender_id"))
            estado = self.peers.get(id_remetente)
            if estado is None:
                raise ErroMensagem("unknown sender")
            if mensagem.get("recipient_id") != self.id_cliente:
                raise ErroMensagem("frame addressed to another client")
            quadro = decodificar_conteudo(mensagem.get("payload"))
            # O sender_id do JSON e posto pelo servidor; o do quadro e autenticado
            # pela tag. Os dois precisam coincidir.
            if quadro[TAMANHO_NONCE:TAMANHO_NONCE + TAMANHO_ID] != estado.id_peer:
                raise ErroMensagem("sender_id mismatch between relay and frame")
            texto = processar_recebimento(estado, self.id_bytes, quadro)
        except ErroReplay as erro:
            self.eventos.put_nowait(Evento("rejeitada", id_remetente, f"replay: {erro}"))
            return
        except (ErroMensagem, ErroProtocolo) as erro:
            self.eventos.put_nowait(Evento("rejeitada", id_remetente, str(erro)))
            return
        self.eventos.put_nowait(Evento("mensagem", id_remetente, texto.decode("utf-8", errors="replace")))
