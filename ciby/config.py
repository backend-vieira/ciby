"""Carregamento de configuração da engagement (YAML ou JSON).

YAML é opcional: se PyYAML não estiver instalado, caímos para JSON. Assim o
núcleo não tem dependência obrigatória de terceiros.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


# Lê a engagement a partir de um arquivo no disco (YAML ou JSON, pela extensão)
def load_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    is_yaml = p.suffix in (".yaml", ".yml")
    return parse_config(text, yaml=is_yaml)


def parse_config(text: str, *, yaml: bool = True) -> dict[str, Any]:
    """Faz o parse de um texto de config (sem passar por arquivo) — usado
    pelo studio, que recebe o conteúdo via HTTP em vez de um caminho.

    ``yaml=True`` (padrão) tenta PyYAML primeiro; JSON é um subconjunto de
    YAML, então isso também cobre texto JSON. Sem PyYAML instalado, ou com
    ``yaml=False``, cai para ``json.loads``.
    """
    if yaml:
        try:
            import yaml as _yaml
        except ImportError:
            return json.loads(text)
        return _yaml.safe_load(text) or {}
    return json.loads(text)
