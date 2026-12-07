"""Exceções do ciby. Tudo que bloqueia uma ação herda de ``CibyError``."""


class CibyError(Exception):
    """Base de todas as exceções do ciby."""


class ScopeViolation(CibyError):
    """Levantada quando um alvo está fora do escopo autorizado.

    Esta é a exceção mais importante do projeto: ela NUNCA deve ser capturada e
    ignorada silenciosamente. Alvo fora de escopo = recusa, não pergunta.
    """


class AuthorizationError(CibyError):
    """Levantada quando a engagement não tem autorização comprovada para iniciar."""


class ApprovalDenied(CibyError):
    """Levantada quando um humano nega (ou não concede) a aprovação exigida."""
