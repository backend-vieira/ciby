"""Gera um painel HTML interativo (um único arquivo, sem internet) com os achados."""

import json
from collections import Counter
from datetime import datetime

from .achado import Achado, SEVERIDADES

# Pontos de risco por severidade, usados na nota geral do painel.
PONTOS = {"info": 0, "baixa": 1, "media": 4, "alta": 10, "critica": 25}


def nota_risco(achados: list[Achado]) -> int:
    """0 = nenhum problema, 100 = muito grave."""
    return min(100, sum(PONTOS[a.severidade] for a in achados))


def gerar(alvo: str, achados: list[Achado]) -> str:
    dados = {
        "alvo": alvo,
        "gerado_em": datetime.now().strftime("%d/%m/%Y %H:%M"),
        "nota": nota_risco(achados),
        "contagem": {s: Counter(a.severidade for a in achados)[s] for s in SEVERIDADES},
        "achados": [a.para_dict() for a in sorted(achados, key=lambda a: (-a.peso, a.modulo, a.titulo))],
    }
    # Os achados trazem texto vindo do alvo (banners, cabeçalhos): o JSON é escapado
    # e o JavaScript usa só textContent, para o painel não executar nada do alvo.
    js = json.dumps(dados, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return MODELO.replace("__DADOS__", js)


MODELO = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Painel ciby</title>
<style>
  :root {
    --fundo: #f6f7f9; --cartao: #ffffff; --texto: #1b1f24; --suave: #5b6470; --borda: #e3e6ea;
    --critica: #9b2fae; --alta: #d63a3a; --media: #d98a00; --baixa: #2a7fc4; --info: #7a838e;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --fundo: #111418; --cartao: #1a1e24; --texto: #e8eaed; --suave: #9aa3ad; --borda: #2b3139;
      --critica: #c86bd8; --alta: #f06a6a; --media: #f0b040; --baixa: #5aa9e6; --info: #8d96a0;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
         background: var(--fundo); color: var(--texto); }
  main { max-width: 1100px; margin: 0 auto; padding: 28px 20px 48px; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 12px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 24px; }
  h2 { font-size: 16px; margin: 0 0 12px; }
  .suave { color: var(--suave); }
  .alvo { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 14px; word-break: break-all; }
  .grade { display: grid; gap: 14px; }
  .topo { grid-template-columns: 220px 1fr; margin-bottom: 14px; }
  @media (max-width: 720px) { .topo { grid-template-columns: 1fr; } }
  .cartao { background: var(--cartao); border: 1px solid var(--borda); border-radius: 12px; padding: 18px; }
  .nota { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
  .nota svg { width: 140px; height: 140px; }
  .nota .valor { font-size: 34px; font-weight: 700; }
  .contagens { grid-template-columns: repeat(5, 1fr); }
  @media (max-width: 720px) { .contagens { grid-template-columns: repeat(3, 1fr); } }
  .contagem { border-left: 4px solid var(--cor); padding: 12px 14px; cursor: pointer; }
  .contagem.ativo { outline: 2px solid var(--cor); }
  .contagem .num { font-size: 28px; font-weight: 700; }
  .contagem .rot { color: var(--suave); font-size: 13px; text-transform: capitalize; }
  .modulos { margin-top: 14px; }
  .barra-linha { display: grid; grid-template-columns: 110px 1fr 36px; gap: 10px; align-items: center; margin: 6px 0; font-size: 14px; }
  .barra { display: flex; height: 14px; border-radius: 4px; overflow: hidden; background: var(--borda); }
  .barra span { display: block; height: 100%; }
  .legenda { display: flex; flex-wrap: wrap; gap: 14px; font-size: 13px; color: var(--suave); margin-top: 10px; }
  .legenda i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; }
  .filtros { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin: 22px 0 12px; }
  input[type=search], select { font: inherit; padding: 7px 10px; border-radius: 8px; border: 1px solid var(--borda);
                                background: var(--cartao); color: var(--texto); }
  input[type=search] { flex: 1; min-width: 200px; }
  button { font: inherit; padding: 7px 12px; border-radius: 8px; border: 1px solid var(--borda);
           background: var(--cartao); color: var(--texto); cursor: pointer; }
  .lista { display: grid; gap: 8px; }
  .achado { background: var(--cartao); border: 1px solid var(--borda); border-left: 4px solid var(--cor);
            border-radius: 10px; padding: 12px 14px; }
  .achado .linha { display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; }
  .selo { font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--cor); min-width: 62px; }
  .mod { font-size: 12px; color: var(--suave); background: var(--fundo); border: 1px solid var(--borda);
         border-radius: 999px; padding: 1px 8px; }
  .titulo { font-weight: 600; flex: 1; }
  .detalhe { color: var(--suave); font-size: 14px; margin-top: 4px; white-space: pre-wrap; word-break: break-word; }
  .vazio { text-align: center; padding: 30px; color: var(--suave); }
  footer { margin-top: 28px; font-size: 13px; color: var(--suave); }
  @media print { .filtros, button { display: none; } .cartao, .achado { break-inside: avoid; } }
</style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>Painel de pentest</h1>
      <div class="alvo" id="alvo"></div>
    </div>
    <div class="suave" id="data"></div>
  </header>

  <section class="grade topo">
    <div class="cartao nota">
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle cx="60" cy="60" r="50" fill="none" stroke="var(--borda)" stroke-width="12"/>
        <circle id="arco" cx="60" cy="60" r="50" fill="none" stroke-width="12" stroke-linecap="round"
                transform="rotate(-90 60 60)" stroke-dasharray="0 999"/>
        <text id="nota-num" x="60" y="68" text-anchor="middle" font-size="30" font-weight="700" fill="currentColor"></text>
      </svg>
      <div><strong id="nota-texto"></strong></div>
      <div class="suave" style="font-size:13px">Nota de risco (0 a 100)</div>
    </div>
    <div>
      <div class="grade contagens" id="contagens"></div>
      <div class="cartao modulos">
        <h2>Achados por módulo</h2>
        <div id="modulos"></div>
        <div class="legenda" id="legenda"></div>
      </div>
    </div>
  </section>

  <div class="filtros">
    <input type="search" id="busca" placeholder="Buscar nos achados..." aria-label="Buscar">
    <select id="modulo" aria-label="Filtrar por módulo"><option value="">Todos os módulos</option></select>
    <button id="limpar">Limpar filtros</button>
    <button id="imprimir">Imprimir / PDF</button>
  </div>
  <div class="suave" id="mostrando" style="font-size:13px;margin-bottom:8px"></div>
  <div class="lista" id="lista"></div>

  <footer>
    Gerado pelo <strong>ciby</strong>. Testes automáticos não substituem uma análise manual:
    confirme cada achado antes de reportar. Use apenas em sistemas que você tem autorização para testar.
  </footer>
</main>

<script id="dados" type="application/json">__DADOS__</script>
<script>
(function () {
  const D = JSON.parse(document.getElementById("dados").textContent);
  const SEV = ["critica", "alta", "media", "baixa", "info"];
  const NOME = { critica: "Crítica", alta: "Alta", media: "Média", baixa: "Baixa", info: "Info" };
  const cor = s => `var(--${s})`;
  const el = (tag, props = {}, filhos = []) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "style") Object.assign(e.style, v); else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
    }
    filhos.forEach(f => e.appendChild(f));
    return e;
  };

  document.getElementById("alvo").textContent = D.alvo;
  document.getElementById("data").textContent = "Gerado em " + D.gerado_em;

  // Nota de risco
  const nota = D.nota, C = 2 * Math.PI * 50;
  const corNota = nota >= 50 ? "critica" : nota >= 25 ? "alta" : nota >= 10 ? "media" : nota > 0 ? "baixa" : "info";
  const arco = document.getElementById("arco");
  arco.setAttribute("stroke", cor(corNota));
  arco.setAttribute("stroke-dasharray", `${(Math.max(nota, 1) / 100) * C} ${C}`);
  document.getElementById("nota-num").textContent = nota;
  document.getElementById("nota-texto").textContent =
    nota >= 50 ? "Risco muito alto" : nota >= 25 ? "Risco alto" : nota >= 10 ? "Risco moderado" : nota > 0 ? "Risco baixo" : "Nada encontrado";

  // Filtros
  const filtro = { sev: new Set(), busca: "", modulo: "" };

  // Cartões de contagem (clicáveis para filtrar)
  const contagens = document.getElementById("contagens");
  SEV.forEach(s => {
    const c = el("div", { class: "cartao contagem", role: "button", tabindex: "0", style: { "--cor": cor(s) },
                          title: "Clique para filtrar" },
      [el("div", { class: "num", text: String(D.contagem[s] || 0) }), el("div", { class: "rot", text: NOME[s] })]);
    c.style.setProperty("--cor", cor(s));
    const alternar = () => {
      filtro.sev.has(s) ? filtro.sev.delete(s) : filtro.sev.add(s);
      c.classList.toggle("ativo");
      desenhar();
    };
    c.addEventListener("click", alternar);
    c.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); alternar(); } });
    contagens.appendChild(c);
  });

  // Barras por módulo
  const porModulo = {};
  D.achados.forEach(a => { (porModulo[a.modulo] ??= {})[a.severidade] = (porModulo[a.modulo][a.severidade] || 0) + 1; });
  const maxTotal = Math.max(1, ...Object.values(porModulo).map(m => Object.values(m).reduce((x, y) => x + y, 0)));
  const modulos = document.getElementById("modulos");
  const sel = document.getElementById("modulo");
  Object.keys(porModulo).sort().forEach(m => {
    const total = Object.values(porModulo[m]).reduce((x, y) => x + y, 0);
    const barra = el("div", { class: "barra", style: { width: (total / maxTotal * 100) + "%" } });
    SEV.forEach(s => {
      const n = porModulo[m][s] || 0;
      if (n) barra.appendChild(el("span", { title: `${NOME[s]}: ${n}`, style: { width: (n / total * 100) + "%", background: cor(s) } }));
    });
    modulos.appendChild(el("div", { class: "barra-linha" },
      [el("div", { text: m }), el("div", {}, [barra]), el("div", { class: "suave", text: String(total) })]));
    sel.appendChild(el("option", { value: m, text: m }));
  });
  if (!D.achados.length) modulos.appendChild(el("div", { class: "suave", text: "Nenhum achado." }));
  const legenda = document.getElementById("legenda");
  SEV.forEach(s => {
    const i = el("i"); i.style.background = cor(s);
    legenda.appendChild(el("span", {}, [i, document.createTextNode(NOME[s])]));
  });

  // Lista de achados
  const lista = document.getElementById("lista");
  function desenhar() {
    lista.replaceChildren();
    const b = filtro.busca.toLowerCase();
    const vis = D.achados.filter(a =>
      (!filtro.sev.size || filtro.sev.has(a.severidade)) &&
      (!filtro.modulo || a.modulo === filtro.modulo) &&
      (!b || (a.titulo + " " + a.detalhe + " " + a.modulo).toLowerCase().includes(b)));
    vis.forEach(a => {
      const card = el("div", { class: "achado" }, [
        el("div", { class: "linha" }, [
          el("span", { class: "selo", text: NOME[a.severidade] }),
          el("span", { class: "titulo", text: a.titulo }),
          el("span", { class: "mod", text: a.modulo }),
        ]),
      ]);
      card.style.setProperty("--cor", cor(a.severidade));
      card.querySelector(".selo").style.setProperty("--cor", cor(a.severidade));
      if (a.detalhe) card.appendChild(el("div", { class: "detalhe", text: a.detalhe }));
      lista.appendChild(card);
    });
    if (!vis.length) lista.appendChild(el("div", { class: "cartao vazio", text: "Nenhum achado com esses filtros." }));
    document.getElementById("mostrando").textContent = `Mostrando ${vis.length} de ${D.achados.length} achado(s)`;
  }

  document.getElementById("busca").addEventListener("input", e => { filtro.busca = e.target.value; desenhar(); });
  sel.addEventListener("change", e => { filtro.modulo = e.target.value; desenhar(); });
  document.getElementById("limpar").addEventListener("click", () => {
    filtro.sev.clear(); filtro.busca = ""; filtro.modulo = "";
    document.getElementById("busca").value = ""; sel.value = "";
    document.querySelectorAll(".contagem.ativo").forEach(c => c.classList.remove("ativo"));
    desenhar();
  });
  document.getElementById("imprimir").addEventListener("click", () => window.print());
  desenhar();
})();
</script>
</body>
</html>
"""
