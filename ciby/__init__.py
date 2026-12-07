"""ciby — assistente de IA para segurança ofensiva (pentest autorizado).

A identidade do projeto são os *guardrails*: nenhuma ação é executada sem passar
por verificação de escopo, gate de aprovação e trilha de auditoria. Veja
``ciby.tools.base.Tool.execute`` — é por lá que TODA ação passa.
"""

__version__ = "0.1.0"

from ciby.exceptions import (
    AuthorizationError,
    ApprovalDenied,
    CibyError,
    ScopeViolation,
)

__all__ = [
    "__version__",
    "CibyError",
    "ScopeViolation",
    "AuthorizationError",
    "ApprovalDenied",
]
