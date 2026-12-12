"""Studio: painel web local para operar o ciby sem a CLI.

Tudo aqui é uma CASCA em volta do core (``ciby.engagement``, ``ciby.tools``,
``ciby.engine.orchestrator``) — nenhum guardrail é reimplementado. A fila de
aprovação do studio (``ciby.studio.approvals.PendingApprovalQueue``) é só
outro ``ApprovalCallback``, chamado pelo MESMO ``Tool.execute``/
``ApprovalPolicy`` que a CLI usa; ``Risk.INTRUSIVE`` continua nunca
auto-aprovável, reforçado no mesmo lugar de sempre (``ApprovalPolicy``).

Depende do extra opcional ``studio`` (fastapi + uvicorn). Sem ele instalado,
o resto do ciby funciona normalmente — só ``ciby studio`` fica indisponível.
"""
