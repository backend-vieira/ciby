"""Carregamento de configuração da engagement (YAML ou JSON).

YAML é opcional: se PyYAML não estiver instalado, caímos para JSON. Assim o
núcleo não tem dependência obrigatória de terceiros.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(
                "Config em YAML requer PyYAML (pip install pyyaml) "
                "ou use um arquivo .json."
            ) from exc
        return yaml.safe_load(text) or {}
    return json.loads(text)
