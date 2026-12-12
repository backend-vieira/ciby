"""Sistema de plugins: dá pra adicionar ferramentas novas sem tocar no core
nem reprojetar nada — é por isso que existe este módulo.

Duas formas de estender, sem precisar editar um único arquivo do ciby:

1) **Pacote Python instalado**, registrado via *entry point* do grupo
   ``ciby.tools`` no ``pyproject.toml`` desse pacote::

       [project.entry-points."ciby.tools"]
       minhas_ferramentas = "meu_pacote.modulo:TOOLS"

   O destino pode ser: uma lista de instâncias de ``Tool``, uma lista de
   *classes* ``Tool``, uma instância/classe única, ou uma função sem
   argumentos que devolve qualquer uma dessas coisas.

2) **Um arquivo solto** numa pasta de plugins (``plugins_dir:`` no
   ``engagement.yaml``, ou a variável de ambiente ``CIBY_PLUGINS_DIR``), com
   um ``TOOLS = [...]`` no módulo — sem precisar empacotar nada, só pra
   testar ou pra um script interno do cliente.

Em qualquer dos dois casos, toda ferramenta carregada TEM que herdar de
``ciby.tools.base.Tool`` — é isso que garante que ela passa pelos MESMOS
guardrails (escopo, aprovação humana, rate limit, auditoria, caderno) de
qualquer ferramenta nativa. Um objeto que não herda de ``Tool`` é rejeitado
com erro claro; um plugin malformado nunca é ignorado em silêncio nem
derruba o carregamento dos outros.

Por padrão, um plugin NUNCA sobrescreve uma ferramenta nativa com o mesmo
nome (evita que um plugin troque sorrateiramente, por exemplo, o
``exploit_sqli`` nativo por uma versão sem os mesmos limites).
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
from pathlib import Path
from typing import Any

from ciby.tools.base import Tool

logger = logging.getLogger("ciby.plugins")

ENTRY_POINT_GROUP = "ciby.tools"


class PluginError(Exception):
    """Levantada quando um plugin está malformado."""


def _materialize(obj: Any) -> list[Tool]:
    """Resolve o que um plugin exportou para uma lista de instâncias de Tool."""
    if callable(obj) and not isinstance(obj, type):
        obj = obj()
    if isinstance(obj, Tool):
        obj = [obj]
    elif isinstance(obj, type) and issubclass(obj, Tool):
        obj = [obj()]
    if not isinstance(obj, (list, tuple)):
        raise PluginError(
            "Plugin inválido: esperava uma Tool, uma lista de Tool/classes "
            f"Tool, ou uma função que devolve isso — recebeu {type(obj)!r}."
        )
    tools: list[Tool] = []
    for item in obj:
        if isinstance(item, type) and issubclass(item, Tool):
            item = item()
        if not isinstance(item, Tool):
            raise PluginError(
                f"Plugin inválido: {item!r} não herda de "
                "ciby.tools.base.Tool — toda ferramenta precisa herdar de "
                "Tool para passar pelos guardrails (escopo/aprovação/auditoria)."
            )
        tools.append(item)
    return tools


def load_entry_point_tools() -> list[Tool]:
    """Carrega ferramentas de pacotes Python instalados via entry points do
    grupo ``ciby.tools``. Um pacote malformado loga um aviso e não derruba
    o carregamento dos outros."""
    from importlib.metadata import entry_points

    tools: list[Tool] = []
    try:
        eps = entry_points(group=ENTRY_POINT_GROUP)
    except TypeError:  # pragma: no cover — assinatura antiga de entry_points()
        eps = entry_points().get(ENTRY_POINT_GROUP, [])  # type: ignore[union-attr]

    for ep in eps:
        try:
            loaded = ep.load()
            tools.extend(_materialize(loaded))
        except Exception as exc:  # noqa: BLE001 — um plugin ruim não derruba o resto
            logger.warning(
                "plugin de entry point '%s' (%s) falhou ao carregar: %s",
                ep.name, ep.value, exc,
            )
    return tools


def load_directory_tools(directory: str | Path) -> list[Tool]:
    """Carrega ferramentas de arquivos ``.py`` soltos numa pasta — cada um
    expondo um ``TOOLS = [...]`` no módulo. Arquivos começando com ``_`` são
    ignorados (convenção para módulo auxiliar, não plugin em si)."""
    path = Path(directory)
    if not path.is_dir():
        return []
    tools: list[Tool] = []
    for py_file in sorted(path.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        module_name = f"ciby_plugin_{py_file.stem}"
        spec = importlib.util.spec_from_file_location(module_name, py_file)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
            exported = getattr(module, "TOOLS", None)
            if exported is None:
                logger.warning("plugin %s não expõe TOOLS — ignorado", py_file)
                continue
            tools.extend(_materialize(exported))
        except Exception as exc:  # noqa: BLE001 — idem: não derruba os outros
            logger.warning("plugin %s falhou ao carregar: %s", py_file, exc)
        finally:
            sys.modules.pop(module_name, None)
    return tools


def resolve_plugins_dir(config: dict[str, Any] | None = None) -> str | None:
    """``plugins_dir:`` no engagement.yaml tem prioridade; senão, a env var
    ``CIBY_PLUGINS_DIR``."""
    if config and config.get("plugins_dir"):
        return str(config["plugins_dir"])
    return os.environ.get("CIBY_PLUGINS_DIR") or None


def build_registry(
    *, plugins_dir: str | Path | None = None, allow_override: bool = False,
) -> dict[str, Tool]:
    """Monta o registro ativo de ferramentas: as nativas do ciby + o que
    entry points e/ou a pasta de plugins acrescentarem. É isto que
    CLI/studio/orquestrador de IA devem usar no lugar de importar
    ``ciby.tools.REGISTRY`` direto, para novas ferramentas entrarem sem
    editar nenhum arquivo do core."""
    from ciby.tools import REGISTRY as NATIVE_REGISTRY

    registry: dict[str, Tool] = dict(NATIVE_REGISTRY)
    native_names = set(registry)

    discovered: list[Tool] = load_entry_point_tools()
    if plugins_dir:
        discovered.extend(load_directory_tools(plugins_dir))

    for tool in discovered:
        if tool.name in native_names and not allow_override:
            logger.warning(
                "plugin tentou registrar '%s', que já é uma ferramenta "
                "nativa do ciby — ignorado (allow_override=True libera isso)",
                tool.name,
            )
            continue
        registry[tool.name] = tool
    return registry
