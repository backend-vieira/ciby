"""Orquestrador de IA — loop de tool-calling com a API da Claude.

Pontos de projeto:
  - As ferramentas expostas ao modelo são as MESMAS ``Tool`` do ciby, e cada
    ``tool_use`` é roteado por ``Tool.execute`` → escopo + aprovação + auditoria
    continuam valendo. O LLM não tem atalho para fora dos trilhos.
  - O import de ``anthropic`` é adiado: o pacote inteiro funciona (e os testes
    rodam) sem a SDK instalada. Só ``run`` precisa dela.
  - O system prompt grava a regra de ouro: operar apenas dentro do escopo e do
    ROE, recon antes de ação, nunca DoS/destrutivo.

Modelo padrão: ``claude-opus-4-8`` (ajuste conforme sua conta/custo).
"""

from __future__ import annotations

import json
from typing import Any

from ciby.engagement import Engagement
from ciby.exceptions import ApprovalDenied, ScopeViolation
from ciby.tools.base import Tool

SYSTEM_PROMPT = """\
Você é o ciby, um assistente de segurança ofensiva para PENTEST AUTORIZADO.

Regras invioláveis:
- Aja SOMENTE contra alvos no escopo autorizado. Se algo parecer fora do escopo,
  não tente — explique por quê.
- Siga a ordem: recon passivo → enumeração → (com aprovação) ação ativa.
- NUNCA proponha negação de serviço, ações destrutivas, ou exfiltração de dados
  reais. Seu objetivo é encontrar e documentar vulnerabilidades, não causar dano.
- Toda ferramenta que você chamar passa por verificação de escopo e aprovação
  humana. Se uma chamada for recusada, respeite a recusa e siga em frente.
- Ao final, produza achados com severidade, evidência e recomendação de correção.
"""


# Converte uma Tool do ciby no formato de schema de tool-calling da API da
# Claude (name/description/input_schema) — o modelo vê exatamente isso
def _tool_schema(tool: Tool) -> dict[str, Any]:
    return {
        "name": tool.name,
        "description": f"[risco={tool.risk.value}] {tool.description}",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Host, IP ou URL alvo (deve estar no escopo).",
                },
                "params": {
                    "type": "object",
                    "description": "Parâmetros opcionais da ferramenta.",
                },
            },
            "required": ["target"],
        },
    }


# Roda o loop de tool-calling: manda o objetivo pro modelo, executa cada
# ferramenta que ele pedir através do MESMO Tool.execute (guardrails
# continuam valendo), devolve o resultado pro modelo, repete até ele parar
class Orchestrator:
    # Guarda a engagement, o registro de ferramentas disponíveis e o modelo a usar
    def __init__(
        self,
        engagement: Engagement,
        tools: dict[str, Tool],
        *,
        model: str = "claude-opus-4-8",
        max_steps: int = 12,
        client: Any | None = None,
    ):
        self.engagement = engagement
        self.tools = tools
        self.model = model
        self.max_steps = max_steps
        # client injetável facilita testes sem chamar a API de verdade.
        self.client = client

    # Roteia uma chamada de ferramenta do modelo para a Tool real,
    # traduzindo ScopeViolation/ApprovalDenied num dict de erro (o modelo
    # vê a recusa como resultado, não como exceção — ele precisa reagir a isso)
    def _dispatch(self, name: str, tool_input: dict[str, Any]) -> dict[str, Any]:
        tool = self.tools.get(name)
        if tool is None:
            return {"error": f"ferramenta desconhecida: {name}"}
        target = tool_input.get("target", "")
        params = tool_input.get("params", {}) or {}
        try:
            result = tool.execute(self.engagement, target, **params)
        except ScopeViolation as exc:
            return {"error": "scope_violation", "detail": str(exc)}
        except ApprovalDenied as exc:
            return {"error": "approval_denied", "detail": str(exc)}
        return {"ok": result.ok, "data": result.data, "error": result.error}

    # Usa o client injetado (testes), ou importa a SDK anthropic sob demanda
    # — o resto do ciby funciona sem ela instalada, só 'run' precisa
    def _get_client(self):
        if self.client is not None:
            return self.client
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(
                "SDK 'anthropic' não instalada. Rode: pip install anthropic"
            ) from exc
        return anthropic.Anthropic()

    def run(self, objective: str) -> str:
        """Executa o loop até o modelo parar de pedir ferramentas."""
        client = self._get_client()
        schemas = [_tool_schema(t) for t in self.tools.values()]
        messages: list[dict[str, Any]] = [{"role": "user", "content": objective}]

        for _ in range(self.max_steps):
            resp = client.messages.create(
                model=self.model,
                max_tokens=2048,
                system=SYSTEM_PROMPT,
                tools=schemas,
                messages=messages,
            )
            messages.append({"role": "assistant", "content": resp.content})

            if resp.stop_reason != "tool_use":
                return "".join(
                    b.text for b in resp.content if getattr(b, "type", "") == "text"
                )

            tool_results = []
            for block in resp.content:
                if getattr(block, "type", "") != "tool_use":
                    continue
                out = self._dispatch(block.name, block.input)
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": json.dumps(out, ensure_ascii=False),
                    }
                )
            messages.append({"role": "user", "content": tool_results})

        return "Limite de passos atingido antes de concluir o objetivo."
