"""Estrutura comum para os achados (findings) de todos os módulos."""

from dataclasses import dataclass, asdict

SEVERIDADES = ["info", "baixa", "media", "alta", "critica"]


@dataclass
class Achado:
    modulo: str
    severidade: str
    titulo: str
    detalhe: str = ""

    def __post_init__(self):
        if self.severidade not in SEVERIDADES:
            raise ValueError(f"severidade inválida: {self.severidade}")

    @property
    def peso(self) -> int:
        return SEVERIDADES.index(self.severidade)

    def para_dict(self) -> dict:
        return asdict(self)
