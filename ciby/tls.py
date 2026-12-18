"""Verifica o certificado e a configuração TLS de um host."""

import socket
import ssl
from datetime import datetime, timezone

from .achado import Achado

VERSOES_FRACAS = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
}


def _info_certificado(host: str, porta: int, timeout: float) -> tuple[dict, str, tuple]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, porta), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            return s.getpeercert(), s.version(), s.cipher()


def _aceita_versao(host: str, porta: int, versao: ssl.TLSVersion, timeout: float) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = versao
        ctx.maximum_version = versao
    except (ValueError, ssl.SSLError):
        return False  # o OpenSSL local nem suporta essa versão
    try:
        with socket.create_connection((host, porta), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


def executar(host: str, porta: int = 443, timeout: float = 10.0) -> list[Achado]:
    achados = []
    try:
        cert, versao, cifra = _info_certificado(host, porta, timeout)
    except ssl.SSLCertVerificationError as e:
        return [Achado("tls", "alta", "Certificado inválido", e.verify_message or str(e))]
    except ssl.SSLError as e:
        return [Achado("tls", "alta", "Falha no handshake TLS", str(e))]

    expira = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
    dias = (expira - datetime.now(timezone.utc)).days
    emissor = dict(x[0] for x in cert.get("issuer", ()))
    sev = "alta" if dias < 7 else "media" if dias < 30 else "info"
    achados.append(Achado("tls", sev, f"Certificado expira em {dias} dias",
                          f"Validade: {expira:%d/%m/%Y}. Emissor: {emissor.get('organizationName', '?')}."))
    achados.append(Achado("tls", "info", f"Conexão usando {versao}", f"Cifra: {cifra[0]} ({cifra[2]} bits)"))

    for nome, v in VERSOES_FRACAS.items():
        if _aceita_versao(host, porta, v, timeout):
            achados.append(Achado("tls", "media", f"Servidor aceita {nome}",
                                  "Versões antigas de TLS são obsoletas e devem ser desativadas."))
    return achados
