"""Scanner de portas TCP com captura de banner."""

import socket
from concurrent.futures import ThreadPoolExecutor

from .achado import Achado

PORTAS_COMUNS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 5984, 6379,
    8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017,
]

# Serviços que normalmente não deveriam estar expostos na internet.
PORTAS_SENSIVEIS = {
    21: ("FTP", "media", "Transmite credenciais sem criptografia."),
    23: ("Telnet", "alta", "Acesso remoto sem criptografia."),
    135: ("MS-RPC", "media", "Serviço interno do Windows exposto."),
    139: ("NetBIOS", "media", "Compartilhamento Windows exposto."),
    445: ("SMB", "alta", "Alvo frequente de ransomware (ex.: EternalBlue)."),
    1433: ("MS SQL Server", "alta", "Banco de dados acessível pela rede."),
    1521: ("Oracle DB", "alta", "Banco de dados acessível pela rede."),
    2375: ("Docker API", "critica", "API do Docker sem TLS permite controle total do host."),
    3306: ("MySQL", "alta", "Banco de dados acessível pela rede."),
    3389: ("RDP", "alta", "Área de trabalho remota exposta; alvo de força bruta."),
    5432: ("PostgreSQL", "alta", "Banco de dados acessível pela rede."),
    5900: ("VNC", "alta", "Acesso remoto gráfico exposto."),
    5984: ("CouchDB", "alta", "Banco de dados acessível pela rede."),
    6379: ("Redis", "critica", "Redis costuma não ter senha por padrão."),
    9200: ("Elasticsearch", "critica", "Costuma permitir leitura de dados sem autenticação."),
    11211: ("Memcached", "alta", "Pode vazar dados e ser usado em ataques de amplificação."),
    27017: ("MongoDB", "critica", "Versões antigas aceitam conexões sem senha."),
}


def interpretar_portas(spec: str) -> list[int]:
    """Converte '22,80,8000-8010' em lista de inteiros. 'comuns' usa a lista padrão."""
    if spec.strip().lower() in ("", "comuns"):
        return list(PORTAS_COMUNS)
    portas: set[int] = set()
    for parte in spec.split(","):
        parte = parte.strip()
        if not parte:
            continue
        if "-" in parte:
            ini, fim = (int(x) for x in parte.split("-", 1))
            if ini > fim:
                ini, fim = fim, ini
            portas.update(range(ini, fim + 1))
        else:
            portas.add(int(parte))
    invalidas = [p for p in portas if not 1 <= p <= 65535]
    if invalidas:
        raise ValueError(f"portas fora do intervalo 1-65535: {invalidas[:5]}")
    return sorted(portas)


def _capturar_banner(sock: socket.socket, host: str, porta: int) -> str:
    try:
        if porta in (80, 8000, 8080, 8888, 3000, 5000, 9000):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        dados = sock.recv(256)
        texto = dados.decode(errors="replace").strip()
        return texto.splitlines()[0][:120] if texto else ""
    except OSError:
        return ""


def checar_porta(host: str, porta: int, timeout: float) -> tuple[int, str] | None:
    try:
        with socket.create_connection((host, porta), timeout=timeout) as s:
            s.settimeout(timeout)
            return porta, _capturar_banner(s, host, porta)
    except OSError:
        return None


def escanear(host: str, portas: list[int], timeout: float = 1.0, threads: int = 100):
    """Retorna lista de (porta, servico, banner) para as portas abertas."""
    socket.gethostbyname(host)  # falha cedo se o host não resolver
    with ThreadPoolExecutor(max_workers=threads) as ex:
        resultados = ex.map(lambda p: checar_porta(host, p, timeout), portas)
    abertas = []
    for r in resultados:
        if r is None:
            continue
        porta, banner = r
        try:
            servico = socket.getservbyport(porta)
        except OSError:
            servico = PORTAS_SENSIVEIS.get(porta, ("?",))[0]
        abertas.append((porta, servico, banner))
    return abertas


def avaliar(abertas) -> list[Achado]:
    achados = []
    for porta, servico, banner in abertas:
        detalhe = f"Banner: {banner}" if banner else ""
        if porta in PORTAS_SENSIVEIS:
            nome, sev, motivo = PORTAS_SENSIVEIS[porta]
            achados.append(Achado("portas", sev, f"Porta {porta} ({nome}) aberta",
                                  f"{motivo} {detalhe}".strip()))
        else:
            achados.append(Achado("portas", "info", f"Porta {porta} ({servico}) aberta", detalhe))
    return achados


def executar(host: str, spec: str = "comuns", timeout: float = 1.0, threads: int = 100) -> list[Achado]:
    return avaliar(escanear(host, interpretar_portas(spec), timeout, threads))
