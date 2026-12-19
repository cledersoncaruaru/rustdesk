import hashlib
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest


AGENTE = Path(__file__).resolve().parents[1] / 'suporte-academic.ps1'
ESCOLA = '00000000-0000-4000-8000-000000000002'
INSTALACAO = '00000000-0000-4000-8000-000000000001'
DESAFIO = 'ABC.' + 'a' * 64


class Compatibilidade(unittest.TestCase):
    def executar_cenario(self, cadastrado, codigo):
        chamadas = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                corpo = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                chamadas.append(corpo)
                if codigo == 0:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                status = codigo if 'senha_temporaria' in corpo else 200
                resposta = json.dumps({'prova': 'prova', 'dispositivo_id': INSTALACAO,
                                       'escola_id': ESCOLA}).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(resposta)))
                self.end_headers()
                self.wfile.write(resposta)

        servidor = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=servidor.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                diretorio = Path(tmp)
                exe = diretorio / 'cliente.cmd'
                exe.write_text('@echo off\n'
                               'if "%1"=="--get-id" echo 123456\n'
                               'if "%1"=="--academic-senha-temporaria" echo Teste123\n'
                               f'if "%1"=="--academic-prova-estacao" echo %4>>"{diretorio / "assinaturas.txt"}"\n'
                               f'if "%1"=="--academic-prova-estacao" echo {"a" * 86}\n', encoding='ascii')
                harness = diretorio / 'teste.ps1'
                harness.write_text(r'''
param($Fonte, $Exe, $Porta, $Token)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$tokens = $null; $erros = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Fonte, [ref]$tokens, [ref]$erros)
if ($erros.Count) { throw 'Erro ao analisar agente' }
foreach ($nome in @('Invoke-Academic', 'Invoke-IdentificacaoLocal')) {
    $funcao = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true) | Select-Object -First 1
    Invoke-Expression $funcao.Extent.Text
}
function Get-Service { param($Name) [pscustomobject]@{ Status = 'Running' } }
function Save-Identity { param($value) }
$Api = "http://127.0.0.1:$Porta/v1"
$serviceName = 'Teste'
$origem = 'https://escola.example'
$pedido = [pscustomobject]@{
    RemoteEndPoint = [pscustomobject]@{ Address = [Net.IPAddress]::Parse('127.0.0.1') }
    Headers = @{ Host='127.0.0.1:48291'; Origin=$origem; 'X-Academic-Desafio'=('ABC.' + ('a' * 64)) }
    RawUrl='/estacao'; HttpMethod='POST'; HasEntityBody=$false
}
$resposta = [pscustomobject]@{ StatusCode=0; Headers=@{}; ContentType=''; ContentLength64=0; OutputStream=[IO.MemoryStream]::new() }
$resposta | Add-Member ScriptMethod Close { }
$contexto = [pscustomobject]@{ Request=$pedido; Response=$resposta }
$identity = [pscustomobject]@{ instalacao_id='00000000-0000-4000-8000-000000000001'; segredo='segredo-de-teste' }
try {
    Invoke-IdentificacaoLocal $contexto $origem $Token $Exe $identity
    Write-Output ('STATUS:' + $resposta.StatusCode)
} catch { Write-Output 'STATUS:ERRO' }
''', encoding='utf-8')
                resultado = subprocess.run(
                    ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(harness),
                     str(AGENTE), str(exe), str(servidor.server_port), 'token' if cadastrado else ''],
                    capture_output=True, text=True, timeout=30, check=True,
                )
                assinaturas = (diretorio / 'assinaturas.txt').read_text().splitlines() if not cadastrado else []
                return resultado.stdout, chamadas, assinaturas
        finally:
            servidor.shutdown()
            servidor.server_close()
            thread.join()

    def test_versao_antiga_rejeita_campo_e_fluxo_continua(self):
        for cadastrado in (True, False):
            with self.subTest(cadastrado=cadastrado):
                saida, chamadas, assinaturas = self.executar_cenario(cadastrado, 400)
                self.assertIn('STATUS:200', saida)
                self.assertEqual(len(chamadas), 2)
                self.assertEqual(chamadas[0]['senha_temporaria'], 'Teste123')
                self.assertNotIn('senha_temporaria', chamadas[1])
                if not cadastrado:
                    original = hashlib.sha256(b'segredo-de-teste').hexdigest()
                    vinculado = hashlib.sha256(f'academic:suporte-remoto:senha:v1\n{original}\nTeste123'.encode()).hexdigest()
                    self.assertEqual(assinaturas, [vinculado, original])

    def test_erros_de_autorizacao_e_servidor_nao_fazem_fallback(self):
        for cadastrado in (True, False):
            for codigo in (0, 403, 500):
                with self.subTest(cadastrado=cadastrado, codigo=codigo):
                    saida, chamadas, _ = self.executar_cenario(cadastrado, codigo)
                    self.assertIn('STATUS:ERRO', saida)
                    self.assertEqual(len(chamadas), 1)


if __name__ == '__main__':
    unittest.main()
