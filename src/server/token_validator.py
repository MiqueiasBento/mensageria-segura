import hmac
import re
import threading
import time

import jwt
import requests

JWKS_GOOGLE = 'https://www.googleapis.com/oauth2/v3/certs'
TOLERANCIA = 30
IDADE_MAXIMA = 300


class ErroToken(ValueError):
    pass


class ValidadorToken:
    def __init__(self, audiencia):
        if not isinstance(audiencia, str) or not audiencia.strip():
            raise ValueError('Configure o identificador OAuth esperado em --oauth-client-id')
        self.audiencia = audiencia
        self._chaves = {}
        self._validade = 0
        self._trava = threading.Lock()

    def _obter_chave(self, kid):
        if not self._trava.acquire(timeout=5):
            raise ErroToken('Validação indisponível')
        try:
            if time.monotonic() >= self._validade or kid not in self._chaves:
                resposta = requests.get(JWKS_GOOGLE, timeout=5)
                resposta.raise_for_status()
                chaves = {}
                for chave in resposta.json()['keys']:
                    if chave.get('kty') == 'RSA' and chave.get('alg', 'RS256') == 'RS256' and chave.get('use', 'sig') == 'sig':
                        chaves[chave['kid']] = jwt.PyJWK.from_dict(chave, algorithm='RS256').key
                controle = resposta.headers.get('Cache-Control', '')
                max_age = re.search(r'max-age=(\d+)', controle)
                ttl = max(0, min(int(max_age.group(1)) - int(resposta.headers.get('Age', '0')), 300)) if max_age else 0
                if 'no-cache' in controle or 'no-store' in controle:
                    ttl = 0
                self._chaves = chaves
                self._validade = time.monotonic() + ttl
            return self._chaves[kid]

        finally:
            self._trava.release()

    def validar(self, token, nonce):
        try:
            if not isinstance(token, str) or not 0 < len(token) <= 16384:
                raise ValueError()
            cabecalho = jwt.get_unverified_header(token)
            if cabecalho.get('alg') != 'RS256' or not isinstance(cabecalho.get('kid'), str):
                raise ValueError()
            chave = self._obter_chave(cabecalho['kid'])
            claims = jwt.decode(token, chave, algorithms=['RS256'], audience=self.audiencia,
                                issuer=['accounts.google.com', 'https://accounts.google.com'],
                                leeway=TOLERANCIA,
                                options={'require': ['iss', 'aud', 'exp', 'iat', 'sub', 'email', 'email_verified', 'nonce']})
            agora = time.time()
            if any(type(claims[c]) is not int for c in ('iat', 'exp')):
                raise ValueError()
            if claims['iat'] < agora - IDADE_MAXIMA - TOLERANCIA or claims['exp'] <= agora or claims['exp'] <= claims['iat']:
                raise ValueError()
            if not isinstance(claims['sub'], str) or not 0 < len(claims['sub'].strip()) <= 255:
                raise ValueError()
            if not isinstance(claims['email'], str) or not re.fullmatch(r'[^\s@]+@[^\s@]+', claims['email']):
                raise ValueError()
            if claims['email_verified'] is not True:
                raise ValueError()
            if not isinstance(claims['nonce'], str) or not hmac.compare_digest(claims['nonce'], nonce):
                raise ValueError()
            if ('azp' in claims and claims['azp'] != self.audiencia) or (isinstance(claims['aud'], list) and len(claims['aud']) > 1 and 'azp' not in claims):
                raise ValueError()
            return {'sub': claims['sub'], 'email': claims['email']}
        except Exception:
            raise ErroToken('ID Token inválido ou validação indisponível') from None
