#!/usr/bin/env python3
"""Valida prova Ed25519 contra a chave pública do peer registrado no HBBS.

Execute atrás de um proxy HTTPS autenticado pela aplicação consumidora. A conta
do processo deve poder ler apenas o SQLite e seus arquivos WAL/SHM; não dê
acesso à chave privada do servidor RustDesk.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_BODY = 2048
MAX_CONCURRENT = 16
FIELDS = {
    "id": re.compile(r"[0-9]{1,16}\Z"),
    "desafio": re.compile(r"[A-Za-z0-9_-]{1,575}\.[a-f0-9]{64}\Z"),
    "assinatura": re.compile(r"[A-Za-z0-9_-]{86}\Z"),
    "instalacao_id": re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\Z"),
    "credencial_hash": re.compile(r"[a-f0-9]{64}\Z"),
}


def validar_prova(db_path: Path, payload: object) -> bool:
    if not isinstance(payload, dict) or set(payload) != set(FIELDS):
        return False
    if any(not isinstance(payload[k], str) or not regex.fullmatch(payload[k]) for k, regex in FIELDS.items()):
        return False
    try:
        assinatura = base64.b64decode(payload["assinatura"] + "==", altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return False
    if len(assinatura) != 64 or base64.urlsafe_b64encode(assinatura).decode().rstrip("=") != payload["assinatura"]:
        return False
    uri = db_path.resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as connection:
        rows = connection.execute("SELECT pk FROM peer WHERE id = ? LIMIT 2", (payload["id"],)).fetchall()
    if len(rows) != 1 or not isinstance(rows[0][0], bytes) or len(rows[0][0]) != 32:
        return False
    mensagem = "\n".join(("academic:suporte-remoto:vinculo:rustdesk:v1", payload["id"], payload["desafio"], payload["instalacao_id"], payload["credencial_hash"]))
    try:
        Ed25519PublicKey.from_public_bytes(rows[0][0]).verify(assinatura, mensagem.encode("ascii"))
    except (ValueError, InvalidSignature):
        return False
    return True


class Servidor(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, address: tuple[str, int], db_path: Path, secret: str):
        super().__init__(address, Handler)
        self.db_path = db_path
        self.secret = secret.encode("ascii")
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(3)
        return request, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Dados de pedidos autenticados não devem aparecer em logs ou rastros.
        pass


class Handler(BaseHTTPRequestHandler):
    server: Servidor
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def responder(self, status: int):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_POST(self):
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode("utf-8"), b"Bearer " + self.server.secret):
            self.responder(401)
            return
        if self.path != "/verificar":
            self.responder(404)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit() or self.headers.get_all("Transfer-Encoding"):
            self.responder(400)
            return
        size = int(lengths[0])
        if not 0 < size <= MAX_BODY or self.headers.get_content_type() != "application/json":
            self.responder(400)
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                self.responder(400)
                return
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=sem_chaves_duplicadas)
            result = validar_prova(self.server.db_path, payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            self.responder(400)
            return
        except (sqlite3.Error, OSError):
            self.responder(503)
            return
        self.responder(204 if result else 403)


def sem_chaves_duplicadas(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON contém chave duplicada")
        result[key] = value
    return result


def main():
    secret = os.environ.get("SUPORTE_IDENTIDADE_SEGREDO", "")
    db = os.environ.get("SUPORTE_HBBS_DB", "")
    if len(secret) < 32 or not secret.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in secret) or not db:
        raise SystemExit("Configuração do verificador inválida")
    # O proxy e o processo ficam na mesma máquina. Não expor HTTP em interfaces públicas.
    server = Servidor(("127.0.0.1", int(os.environ.get("SUPORTE_VERIFICADOR_PORTA", "48292"))), Path(db), secret)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
