"""Gates de aprovação (human-in-the-loop).

Níveis de risco:
  - ``passive``   : coleta sem tocar o alvo (ex.: resolução DNS). Auto-aprovado.
  - ``active``    : interage com o alvo sem alterar estado (ex.: port scan).
  - ``intrusive`` : explora, escreve ou altera estado. Sempre exige humano.

A política decide o que é automático e o que precisa de ``ApprovalCallback``.
Em consultoria, o padrão conservador é: só ``passive`` roda sozinho.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable, Protocol


# Nível de risco de uma ação: controla se roda sozinha ou exige aprovação humana
class Risk(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"


class Noise(str, Enum):
    """Quão provável é a ação disparar IDS/IPS/WAF/SIEM do alvo.

    Independente de ``Risk`` (que mede impacto/reversibilidade): uma ação
    pode ser de baixo risco mas muito ruidosa (ex.: gobuster, com centenas de
    404), ou de alto risco mas discreta. ``MEDIUM``/``HIGH`` disparam um
    alerta visível antes de rodar (ver ``ciby.console.alert_noise``).
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# Pedido de aprovação enviado ao humano (ou ao callback) antes de uma ação arriscada
@dataclass(frozen=True)
class ApprovalRequest:
    tool: str
    target: str
    risk: Risk
    description: str
    params: dict


# Protocolo do callback que decide aprovar/negar — a CLI usa cli_prompt, o studio usa a fila de aprovação
class ApprovalCallback(Protocol):
    # Recebe o pedido e devolve True (autoriza) ou False (nega)
    def __call__(self, request: ApprovalRequest) -> bool: ...


def cli_prompt(request: ApprovalRequest) -> bool:
    """Callback de aprovação interativa no terminal."""
    print("\n" + "=" * 60)
    print(f"  APROVAÇÃO NECESSÁRIA — risco: {request.risk.value.upper()}")
    print(f"  Ferramenta : {request.tool}")
    print(f"  Alvo       : {request.target}")
    print(f"  Descrição  : {request.description}")
    if request.params:
        print(f"  Parâmetros : {request.params}")
    print("=" * 60)
    try:
        answer = input("  Autorizar esta ação? [s/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("s", "sim", "y", "yes")


def deny_all(request: ApprovalRequest) -> bool:
    """Callback que nega tudo — útil para dry-run e testes."""
    return False


@dataclass
class ApprovalPolicy:
    """Decide se uma ação precisa de aprovação humana e a obtém.

    ``Risk.INTRUSIVE`` NUNCA pode ser auto-aprovado — nem por engano num
    ``engagement.yaml`` mal escrito, nem por flag de CLI. Isso é reforçado em
    ``__post_init__``, não por convenção de quem monta o auto_approve.
    """

    callback: ApprovalCallback = cli_prompt
    auto_approve: frozenset[Risk] = frozenset({Risk.PASSIVE})
    dry_run: bool = False

    def __post_init__(self) -> None:
        # Valida a própria config assim que é criada: nunca deixa
        # Risk.INTRUSIVE entrar na lista de auto-aprovação
        if Risk.INTRUSIVE in self.auto_approve:
            raise ValueError(
                "Risk.INTRUSIVE não pode estar em auto_approve. Ações "
                "intrusivas (exploração) sempre exigem aprovação humana "
                "explícita, sem exceção."
            )

    def requires_human(self, risk: Risk) -> bool:
        # True se este nível de risco não está na lista de auto-aprovação
        return risk not in self.auto_approve

    def authorize(self, request: ApprovalRequest) -> bool:
        # Decide se a ação pode rodar: dry-run bloqueia tudo, risco
        # auto-aprovado passa direto, o resto pergunta ao callback
        # Dry-run nunca executa: só auditamos a intenção da ação.
        if self.dry_run:
            return False
        if not self.requires_human(request.risk):
            return True
        return bool(self.callback(request))
