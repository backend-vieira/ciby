"""Procura arquivos e diretórios sensíveis expostos no servidor web."""

import time
from concurrent.futures import ThreadPoolExecutor

from .achado import Achado
from .http_util import requisitar

# (caminho, severidade se encontrado, descrição, texto que confirma o achado ou None)
CAMINHOS_PADRAO = [
    ("/.git/HEAD", "critica", "Repositório Git exposto: o código-fonte pode ser baixado.", "ref:"),
    ("/.git/config", "critica", "Configuração do Git exposta.", "[core]"),
    ("/.env", "critica", "Arquivo .env pode conter senhas e chaves de API.", "="),
    ("/.svn/entries", "alta", "Repositório SVN exposto.", None),
    ("/.DS_Store", "baixa", "Arquivo do macOS que lista nomes de arquivos.", None),
    ("/backup.zip", "alta", "Backup acessível publicamente.", None),
    ("/backup.sql", "critica", "Dump de banco de dados acessível.", None),
    ("/dump.sql", "critica", "Dump de banco de dados acessível.", None),
    ("/config.php.bak", "alta", "Cópia de configuração com possível senha.", None),
    ("/wp-config.php.bak", "critica", "Backup da configuração do WordPress.", None),
    ("/phpinfo.php", "media", "phpinfo() revela detalhes do servidor.", "phpinfo"),
    ("/info.php", "media", "Possível phpinfo() exposto.", "phpinfo"),
    ("/server-status", "media", "Status do Apache revela requisições em andamento.", "Apache"),
    ("/actuator/env", "critica", "Spring Boot Actuator expõe variáveis de ambiente.", None),
    ("/actuator", "media", "Spring Boot Actuator exposto.", None),
    ("/.well-known/security.txt", "info", "Contato de segurança publicado (boa prática).", None),
    ("/robots.txt", "info", "robots.txt pode citar áreas escondidas.", None),
    ("/sitemap.xml", "info", "Sitemap disponível.", None),
    ("/admin", "info", "Painel administrativo encontrado.", None),
    ("/administrator", "info", "Painel administrativo encontrado.", None),
    ("/wp-login.php", "info", "Login do WordPress encontrado.", None),
    ("/phpmyadmin/", "media", "phpMyAdmin acessível pela internet.", None),
    ("/swagger-ui.html", "baixa", "Documentação da API exposta.", None),
    ("/api/swagger.json", "baixa", "Especificação da API exposta.", None),
    ("/graphql", "info", "Endpoint GraphQL encontrado.", None),
]


def carregar_lista(arquivo: str) -> list[tuple]:
    caminhos = []
    with open(arquivo, encoding="utf-8") as f:
        for linha in f:
            linha = linha.strip()
            if linha and not linha.startswith("#"):
                caminho = linha if linha.startswith("/") else "/" + linha
                caminhos.append((caminho, "info", "Encontrado pela lista personalizada.", None))
    return caminhos


def _assinatura_404(base: str, timeout: float) -> tuple[int, int]:
    """Pede um caminho que não existe para detectar sites que respondem 200 para tudo."""
    r = requisitar(base + "/ciby-nao-existe-7f3a9c", timeout=timeout, seguir_redirecionamento=False)
    return r.status, len(r.corpo)


def executar(base: str, caminhos=None, timeout: float = 10.0, threads: int = 10,
             atraso: float = 0.0) -> list[Achado]:
    caminhos = caminhos or CAMINHOS_PADRAO
    status_falso, tam_falso = _assinatura_404(base, timeout)

    def testar(item):
        caminho, sev, desc, prova = item
        if atraso:
            time.sleep(atraso)
        try:
            r = requisitar(base + caminho, timeout=timeout, seguir_redirecionamento=False)
        except OSError:
            return None
        if r.status == 200:
            if status_falso == 200 and abs(len(r.corpo) - tam_falso) < 50:
                return None  # mesma página do "não encontrado"
            if prova and prova.lower() not in r.corpo.decode(errors="ignore").lower():
                return None
            return Achado("diretorios", sev, f"Encontrado: {caminho} (200)", desc)
        if r.status in (401, 403) and sev != "info":
            return Achado("diretorios", "info", f"Existe mas protegido: {caminho} ({r.status})", desc)
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        return [a for a in ex.map(testar, caminhos) if a]
