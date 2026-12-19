"""Testes usando um servidor HTTP local, de propósito inseguro, como alvo."""

import http.server
import socket
import threading
import unittest

from ciby import cabecalhos, diretorios, painel, portas, relatorio
from ciby.achado import Achado
from ciby.cli import main
from ciby.http_util import Resposta


class AlvoInseguro(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.git/HEAD":
            corpo = b"ref: refs/heads/main\n"
        elif self.path == "/.env":
            corpo = b"<html>pagina normal sem segredos</html>"  # não deve contar como .env
        elif self.path == "/":
            corpo = b"<html>inicio</html>"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.29")
        self.send_header("Set-Cookie", "sessao=abc123; Path=/")
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, *args):
        pass


class TestComServidor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AlvoInseguro)
        cls.porta = cls.servidor.server_address[1]
        cls.url = f"http://127.0.0.1:{cls.porta}"
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()

    def test_portas_encontra_servidor(self):
        achados = portas.executar("127.0.0.1", str(self.porta), timeout=1)
        self.assertEqual(len(achados), 1)
        self.assertIn(str(self.porta), achados[0].titulo)

    def test_cabecalhos(self):
        titulos = [a.titulo for a in cabecalhos.executar(self.url)]
        self.assertIn("Cabeçalho ausente: Content-Security-Policy", titulos)
        self.assertIn("Server revela versão do software", titulos)
        self.assertTrue(any("Cookie 'sessao'" in t for t in titulos))
        # HSTS só é exigido em HTTPS
        self.assertNotIn("Cabeçalho ausente: Strict-Transport-Security", titulos)

    def test_diretorios(self):
        achados = diretorios.executar(self.url)
        titulos = [a.titulo for a in achados]
        self.assertIn("Encontrado: /.git/HEAD (200)", titulos)
        self.assertFalse(any("/.env" in t for t in titulos), "falso positivo em /.env")
        git = next(a for a in achados if "/.git/HEAD" in a.titulo)
        self.assertEqual(git.severidade, "critica")

    def test_cli_completo_retorna_1_com_achado_critico(self):
        codigo = main(["completo", self.url, "-p", str(self.porta), "--sem-cor"])
        self.assertEqual(codigo, 1)


class TestUnidades(unittest.TestCase):
    def test_interpretar_portas(self):
        self.assertEqual(portas.interpretar_portas("80,22,1000-1002"), [22, 80, 1000, 1001, 1002])
        self.assertEqual(portas.interpretar_portas("comuns"), portas.PORTAS_COMUNS)
        with self.assertRaises(ValueError):
            portas.interpretar_portas("70000")

    def test_porta_fechada(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            livre = s.getsockname()[1]
        self.assertEqual(portas.executar("127.0.0.1", str(livre), timeout=0.5), [])

    def test_porta_sensivel(self):
        achados = portas.avaliar([(6379, "redis", "")])
        self.assertEqual(achados[0].severidade, "critica")

    def test_cabecalhos_seguros_nao_geram_alerta(self):
        resp = Resposta("https://ok.exemplo", 200, [
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
            ("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Lax"),
        ])
        self.assertEqual(cabecalhos.avaliar(resp), [])

    def test_cors_inseguro(self):
        resp = Resposta("https://x", 200, [("Access-Control-Allow-Origin", "*"),
                                            ("Access-Control-Allow-Credentials", "true")])
        self.assertTrue(any(a.titulo == "CORS inseguro" for a in cabecalhos.avaliar(resp)))

    def test_relatorio_markdown(self):
        md = relatorio.markdown("exemplo.com", [Achado("tls", "alta", "Teste | pipe", "a|b")])
        self.assertIn("| Alta | 1 |", md)
        self.assertIn("Teste \\| pipe", md)

    def test_painel_escapa_conteudo_do_alvo(self):
        html = painel.gerar("alvo", [Achado("portas", "info", "Porta 80", "Banner: </script><script>alert(1)</script>")])
        self.assertNotIn("<script>alert(1)", html)
        self.assertEqual(html.count("</script>"), 2)  # só os dois scripts do próprio painel

    def test_nota_risco(self):
        self.assertEqual(painel.nota_risco([]), 0)
        self.assertEqual(painel.nota_risco([Achado("x", "critica", "y")] * 10), 100)

    def test_severidade_invalida(self):
        with self.assertRaises(ValueError):
            Achado("x", "grave", "y")


if __name__ == "__main__":
    unittest.main()
