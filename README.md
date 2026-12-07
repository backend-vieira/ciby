# ciby

Assistente de IA para **segurança ofensiva em pentest autorizado**.

O ciby não é "uma IA que hackeia". Ele é um **orquestrador** que chama
ferramentas de segurança dentro de trilhos rígidos: toda ação passa por
verificação de escopo, gate de aprovação humana e trilha de auditoria
à prova de adulteração. É isso que separa uma ferramenta profissional de
consultoria de algo problemático.

> ⚠️ **Uso autorizado apenas.** Rode o ciby somente contra sistemas para os
> quais você tem autorização por escrito (contrato + Rules of Engagement).
> Sem `authorization.authorized: true` e uma referência de ROE, a engagement
> nem inicia. Testar sistemas de terceiros sem autorização é crime (no Brasil,
> Lei 12.737/2012 e correlatas).

## Arquitetura

```
Orquestrador LLM (Claude via tool-calling)   ← planeja e decide
        │
CAMADA DE GUARDRAIL                            ← TODA ação passa aqui
  scope check · approval gate · audit log · dry-run · kill via negação
        │
Ferramentas (Tool.execute)        Estado / Auditoria
  dns_lookup (passive)             audit/*.jsonl (hash-chain)
  port_scan (active)
  http_fingerprint (active)
```

A **regra de ouro**: nenhuma ferramenta roda direto. Tudo passa por
`ciby/tools/base.py::Tool.execute`, que verifica escopo → pede aprovação →
audita → executa → audita o resultado. O LLM chama exatamente esse caminho,
então os trilhos valem para humano e IA igualmente.

## Estrutura

| Arquivo | Papel |
|---|---|
| `ciby/scope.py` | Cerca de escopo (domínios + CIDRs, exclusões vencem) |
| `ciby/audit.py` | Log append-only com encadeamento de hash (tamper-evident) |
| `ciby/approval.py` | Níveis de risco e human-in-the-loop |
| `ciby/engagement.py` | Exige autorização; amarra escopo+auditoria+aprovação |
| `ciby/tools/base.py` | Choke point: onde os guardrails são aplicados |
| `ciby/tools/recon.py` | Recon em Python puro (DNS, port scan, HTTP) |
| `ciby/tools/osint.py` | OSINT restrito ao escopo (subdomínios via CT, vazamentos do domínio) |
| `ciby/engine/orchestrator.py` | Loop de tool-calling com a API da Claude |
| `ciby/cli.py` | Linha de comando |

### OSINT — somente por domínio autorizado

As ferramentas de OSINT operam sobre o **domínio do cliente** (que passa pela
cerca de escopo), nunca sobre uma pessoa física. **Não há** busca por CPF, nome
ou telefone de indivíduos: isso é vigilância, não pentest, e está fora do projeto
por decisão de design e por conformidade com a LGPD.

## Uso

```bash
# 1. Configure a engagement (NUNCA comite o arquivo real)
cp engagement.example.yaml engagement.yaml
#   edite com os dados do contrato/ROE e o escopo real

# 2. Teste a cerca de escopo
python -m ciby.cli -c engagement.yaml scope-check app.acme.example
python -m ciby.cli -c engagement.yaml scope-check google.com     # FORA

# 3. Recon (passivo roda sozinho; ativo pede aprovação)
python -m ciby.cli -c engagement.yaml recon app.acme.example

# 4. OSINT restrito ao escopo (subdomínios + vazamentos do domínio)
python -m ciby.cli -c engagement.yaml osint acme.example

# 5. Dry-run: não executa nada, só audita a intenção
python -m ciby.cli -c engagement.yaml --dry-run recon app.acme.example

# 6. Confira a integridade da auditoria
python -m ciby.cli -c engagement.yaml verify-audit

# 7. Loop de IA (requer: pip install anthropic + export ANTHROPIC_API_KEY=...)
python -m ciby.cli -c engagement.yaml run "mapeie a superfície web de app.acme.example"
```

Config em YAML requer PyYAML (`pip install pyyaml`); sem ele, use `.json`.

## Testes

```bash
python -m unittest discover -s tests -v
```

## Integração com NotebookLM

O NotebookLM não tem API pública oficial, então não há integração automática.
O fluxo suportado é manual: o `ciby` gera os relatórios/arquivos da engagement
e você os sobe no NotebookLM para resumir e consultar. (O módulo de relatório
está no roadmap.)

## Roadmap

- [x] IA ligada (orquestrador de tool-calling da Claude)
- [x] OSINT restrito ao escopo (subdomínios via CT + vazamentos por domínio)
- [ ] Banco de findings (SQLite) com severidade/CVSS e evidência
- [ ] Geração de relatório (Markdown → PDF) — insumo para o NotebookLM
- [ ] Verificação da janela de tempo (start/end) da engagement
- [ ] Wrappers para nmap / nuclei / ffuf (classe `ExternalTool` + isolamento)
- [ ] Rate limiting e controle de blast radius por alvo
- [ ] Modo agente com fases (recon → enum → exploit → report)
