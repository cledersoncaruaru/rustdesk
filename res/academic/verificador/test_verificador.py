import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verificador import Servidor


class VerificadorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'hbbs.sqlite3'
        self.writer = sqlite3.connect(self.db)
        self.writer.execute('PRAGMA journal_mode=WAL')
        self.writer.execute('CREATE TABLE peer (id TEXT, pk BLOB NOT NULL)')
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.writer.execute('INSERT INTO peer VALUES (?, ?)', ('123456', public))
        self.writer.commit()
        self.secret = 'segredo-de-teste-com-mais-de-32-caracteres'
        self.payload = {'id': '123456', 'desafio': 'ABC-_' + '.' + 'a' * 64,
                        'instalacao_id': '00000000-0000-4000-8000-000000000001',
                        'credencial_hash': 'a' * 64}
        message = '\n'.join(('academic:suporte-remoto:vinculo:rustdesk:v1', self.payload['id'],
                             self.payload['desafio'], self.payload['instalacao_id'], self.payload['credencial_hash']))
        self.payload['assinatura'] = base64.urlsafe_b64encode(self.key.sign(message.encode())).decode().rstrip('=')
        self.server = Servidor(('127.0.0.1', 0), self.db, self.secret)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.writer.close()
        self.tmp.cleanup()

    def request(self, payload=None, token=None, raw=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        body = json.dumps(payload if payload is not None else self.payload).encode() if raw is None else raw
        connection.request('POST', '/verificar', body=body, headers={
            'Authorization': 'Bearer ' + (self.secret if token is None else token),
            'Content-Type': 'application/json'})
        response = connection.getresponse()
        result = response.status
        response.read()
        connection.close()
        return result

    def test_prova_valida_com_leitura_wal(self):
        self.assertEqual(204, self.request())

    def test_senha_vinculada_na_primeira_identificacao(self):
        original = self.payload['credencial_hash']
        senha = 'Temporaria123'
        derivado = hashlib.sha256(f'academic:suporte-remoto:senha:v1\n{original}\n{senha}'.encode('ascii')).hexdigest()
        payload = dict(self.payload, credencial_hash=derivado)
        message = '\n'.join(('academic:suporte-remoto:vinculo:rustdesk:v1', payload['id'],
                             payload['desafio'], payload['instalacao_id'], derivado))
        payload['assinatura'] = base64.urlsafe_b64encode(self.key.sign(message.encode())).decode().rstrip('=')
        self.assertEqual(204, self.request(payload))
        alterado = hashlib.sha256(f'academic:suporte-remoto:senha:v1\n{original}\noutra'.encode('ascii')).hexdigest()
        self.assertEqual(403, self.request(dict(payload, credencial_hash=alterado)))
        self.assertEqual(403, self.request(dict(payload, credencial_hash=original)))

    def test_consultas_concorrentes(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertEqual([204] * 18, list(pool.map(lambda _: self.request(), range(18))))

    def test_recusa_modificacao_e_outro_peer(self):
        for field, value in [('id', '999999'), ('desafio', 'ABC-_' + '.' + 'b' * 64),
                             ('instalacao_id', '00000000-0000-4000-8000-000000000002'),
                             ('credencial_hash', 'b' * 64)]:
            payload = dict(self.payload, **{field: value})
            self.assertEqual(403, self.request(payload))
        other = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.writer.execute('UPDATE peer SET pk = ?', (other,))
        self.writer.commit()
        self.assertEqual(403, self.request())

    def test_autenticacao_formato_e_limites(self):
        self.assertEqual(401, self.request(token='errado'))
        self.assertEqual(403, self.request(dict(self.payload, extra='campo')))
        self.assertEqual(400, self.request(raw=b'{"id":"a","id":"b"}'))
        self.assertEqual(400, self.request(raw=b'x' * 2049))

    def test_duplicidade_e_falha_banco(self):
        public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.writer.execute('INSERT INTO peer VALUES (?, ?)', ('123456', public))
        self.writer.commit()
        self.assertEqual(403, self.request())
        self.server.db_path = Path(self.tmp.name) / 'inexistente'
        self.assertEqual(503, self.request())


if __name__ == '__main__':
    unittest.main()
