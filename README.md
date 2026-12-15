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
| `ciby/tools/external.py` | Scanners de pentest (nmap, nuclei, gobuster) com segurança embutida |
| `ciby/tools/vulnscan.py` | Correlação de serviços (nmap) com CVEs conhecidos (NVD) |
| `ciby/tools/exploit.py` | Exploração ativa (sqlmap, XSS, SSRF, SSTI, command injection). Sempre `Risk.INTRUSIVE` — aprovação humana obrigatória, sem exceção |
| `ciby/tools/postexploit.py` | Pós-exploração (assumed breach): privesc/persistência/lateral, allowlist fixa, nunca comando arbitrário |
| `ciby/tools/webchecks.py` | Configuração web e controle de acesso: cabeçalhos de segurança, flags de cookie, exposição de `.git`/`.env`/backup, CORS mal configurado — OWASP A01/A02:2025 |
| `ciby/tools/supplychain.py` | Dependências vulneráveis (requirements.txt/package.json) correlacionadas via OSV.dev — OWASP A03:2025 |
| `ciby/tools/hardening.py` | TLS fraco/certificado, scripts de terceiro sem Subresource Integrity, vazamento de stack trace — OWASP A04/A08/A10:2025 |
| `ciby/ratelimit.py` | Rate limiting / controle de blast radius por alvo (opt-in via config) |
| `ciby/report_pdf.py` | Relatório em PDF (mesma estrutura do Markdown), via reportlab |
| `ciby/engine/orchestrator.py` | Loop de tool-calling com a API da Claude |
| `ciby/events.py` | Barramento de eventos em processo (usado pelo studio) |
| `ciby/plugins.py` | Sistema de plugins: ferramentas novas sem editar o core (entry points / plugins_dir) |
| `ciby/studio/session.py` | Sessão persistida do studio — a engagement volta sozinha ao reabrir |
| `ciby/studio/` | Painel web local (FastAPI) — mesma casca sobre os mesmos guardrails |
| `ciby/cli.py` | Linha de comando |

### Isolamento em container (Docker)

Os scanners externos (`nmap`, `nuclei`, `gobuster`, `sqlmap`) podem rodar
isolados num container Docker em vez de direto no host — sem privilégio,
sistema de arquivos somente leitura, memória e PIDs limitados:

```bash
python -m ciby.cli -c engagement.yaml scan app.acme.example --docker
python -m ciby.cli -c engagement.yaml exploit-sqli "https://.../?id=1" --confirm --docker
```

Exige Docker instalado e o daemon acessível. As imagens padrão
(`ciby/tools/external.py::DEFAULT_DOCKER_IMAGES`) são sugestões — confirme a
tag certa para o seu ambiente antes de produção.

### Rate limiting / blast radius

Opt-in via `engagement.yaml`:

```yaml
rate_limit:
  max_actions: 20          # por alvo, na janela abaixo
  window_seconds: 60
  min_interval_seconds: 1  # intervalo mínimo entre ações no mesmo alvo
```

Sem essa seção, não há limite (compatível com o comportamento anterior).

### Visibilidade em tempo real: console, caderno de campo e alertas de ruído

Durante o ataque, três coisas ficam visíveis ao vivo (tudo isso vai para
`stderr`, nunca para `stdout` — a saída JSON de scripts continua limpa):

- **Vulnerabilidades em destaque** (`ciby/console.py`): toda ferramenta que
  implementa `to_findings()` (nuclei, CVE lookup, sqlmap, XSS, SSRF,
  pós-exploração) imprime um bloco colorido por severidade assim que a
  vulnerabilidade é descoberta — não é preciso esperar o relatório final.
- **Caderno de campo** (`ciby/notebook.py`): um arquivo Markdown que cresce
  sozinho, linha por linha, com timestamp, registrando cada passo executado
  (ferramenta, alvo, risco, resultado) e cada vulnerabilidade encontrada, com
  detalhes completos. É diferente do log de auditoria (encadeado por hash,
  para prova de integridade) e do relatório final (polido, gerado sob
  demanda) — serve para acompanhar com `tail -f` durante o trabalho, e também
  como fonte para o NotebookLM. Ligado por padrão em `notebook/<nome>.md`;
  desative com `notebook: false` no `engagement.yaml`, ou dê um caminho
  customizado com `notebook: caminho/arquivo.md`.
- **Alerta de ruído** (`Noise` em `ciby/approval.py`): cada ferramenta tem,
  além do `Risk` (impacto), um nível de `Noise` (chance de disparar
  detecção — IDS/IPS/WAF/SIEM/EDR no alvo), independente um do outro. Antes
  do prompt de aprovação, se o `Noise` for `MEDIUM` ou `HIGH` (ex.: nmap,
  nuclei, gobuster, sqlmap, pós-exploração — todos `HIGH`; XSS/SSRF
  `MEDIUM`), aparece um aviso bem visível avisando que aquela ação pode
  acionar o alarme do ambiente monitorado, antes de você confirmar.

O banco de findings (`findings_db`) e o caderno (`notebook`) agora são
ligados **por padrão** ao construir a engagement (`Engagement.from_config`),
igual já acontecia com o log de auditoria — nenhuma linha extra é mais
necessária na CLI nem no orquestrador de IA para registrar e mostrar o que
foi descoberto.

### Pós-exploração — o que foi deliberadamente deixado de fora

`postexploit_probe` opera sobre um host **já comprometido** (foothold) via SSH,
mas só roda um conjunto **fixo** de comandos de enumeração somente-leitura
(privesc/persistência/lateral). Por design, o ciby **não** inclui:
- Execução de comando arbitrário remoto (viraria um shell/C2 genérico)
- Instalação real de persistência (backdoor, cron, chave SSH nova)
- Pivot de tráfego de verdade (só testa conectividade TCP, não ataca através)

Isso mantém a ferramenta auditável e sem risco de virar um implante.

### OSINT — somente por domínio autorizado

As ferramentas de OSINT operam sobre o **domínio do cliente** (que passa pela
cerca de escopo), nunca sobre uma pessoa física. **Não há** busca por CPF, nome
ou telefone de indivíduos: isso é vigilância, não pentest, e está fora do projeto
por decisão de design e por conformidade com a LGPD.

### Checagens derivadas do OWASP Top 10:2025

`ciby/tools/webchecks.py` e `ciby/tools/supplychain.py` implementam as
categorias do [OWASP Top 10:2025](https://top10.owasp.org/2025/pt-BR/) que
ainda não tinham ferramenta dedicada:

| Ferramenta | Categoria OWASP | Risco | Ruído |
|---|---|---|---|
| `security_headers_check` | A02 — Configuração Insegura | passivo | baixo |
| `cookie_flags_check` | A02 — Configuração Insegura | passivo | baixo |
| `git_exposure_check` | A01 — Controle de Acesso Quebrado | ativo | médio |
| `cors_misconfig_check` | A01 — Controle de Acesso Quebrado | ativo | baixo |
| `ssti_probe` | A05 — Injeção | **intrusivo** | médio |
| `command_injection_probe` | A05 — Injeção | **intrusivo** | alto |
| `dependency_scan` | A03 — Falhas na Cadeia de Suprimentos | passivo | baixo |
| `tls_config_check` | A04 — Falhas Criptográficas | passivo | baixo |
| `sri_check` | A08 — Integridade de Software e Dados | passivo | baixo |
| `error_disclosure_probe` | A10 — Manuseio de Condições Excepcionais | ativo | baixo |

`ssti_probe` injeta expressões aritméticas de engines comuns (Jinja2/Twig,
FreeMarker, ERB, Velocity) num parâmetro e confirma que o resultado foi
*calculado* pelo servidor, não só refletido. `command_injection_probe` é
cego por tempo: injeta `sleep N` em variantes de shell e mede o atraso
contra uma linha de base — o único efeito colateral é esse atraso, nunca um
comando arbitrário de verdade. Ambos são `Risk.INTRUSIVE`: a mesma regra de
aprovação humana obrigatória de `exploit.py` se aplica, sem exceção.

`dependency_scan` lê um manifest (`requirements.txt` no formato "pip
freeze", ou o bloco `dependencies`/`devDependencies` de um `package.json`) e
consulta [OSV.dev](https://osv.dev/) em lote para cada pacote+versão — sem
tocar o alvo, por isso é `Risk.PASSIVE`.

`tls_config_check` faz handshakes TLS normais (nenhum payload de aplicação)
para checar se o servidor ainda aceita TLS 1.0/1.1 e quantos dias faltam
para o certificado expirar. `sri_check` lê o HTML normal da página e lista
`<script>` de outro domínio sem atributo `integrity` — se o CDN/terceiro for
comprometido, o código injetado roda sem checagem. `error_disclosure_probe`
manda algumas requisições com entrada inesperada (parâmetro nulo, tipo
inválido) e confere se a resposta vaza stack trace em vez de falhar de
forma controlada; por sair do fluxo normal da aplicação é `Risk.ACTIVE`.

As categorias A06 (Design Inseguro), A07 (Falhas de Autenticação) e A09
(Falhas de Registro e Alerta) ficam de fora de propósito: só dá pra avaliar
com contexto que um scanner externo não tem (fluxo de login real, o que o
sistema de log do cliente de fato grava/alerta, decisões de arquitetura) —
testar "de fora" nelas tende a virar ruído ou vulnerar o escopo sem
necessidade (ex.: tentativa de login é força bruta de credencial).

## Plugins — ferramentas novas sem reescrever a arquitetura

Quando aparecer uma ferramenta nova (uma CLI de scanner diferente, uma API
de alguma integração, um check específico de um cliente), ela entra no ciby
**sem editar nenhum arquivo do core** — nem `cli.py`, nem `studio/`, nem o
registro de ferramentas. Duas formas, das mais simples à mais formal:

**1) Um arquivo solto numa pasta** (mais rápido, bom para scripts internos):

```python
# plugins/minha_ferramenta.py
from ciby.approval import Risk, Noise
from ciby.tools.base import Tool

class MinhaFerramenta(Tool):
    name = "minha_ferramenta"
    risk = Risk.PASSIVE        # ou ACTIVE/INTRUSIVE — mesmas regras de sempre
    noise = Noise.LOW          # opcional
    description = "O que ela faz."

    def _run(self, target, **params):
        return {"resultado": "..."}

TOOLS = [MinhaFerramenta()]
```

Aponte `plugins_dir: plugins/` no `engagement.yaml` (ou `export
CIBY_PLUGINS_DIR=plugins/`) — a ferramenta aparece em `ciby tools-list`, pode
ser chamada com `ciby tool-run minha_ferramenta <alvo>`, pela IA (`ciby run`)
e no studio (aba "Ferramentas"), **sem reiniciar nada além de carregar a
engagement de novo**.

**2) Um pacote Python instalado**, via *entry point* (para distribuir/versionar
de verdade):

```toml
# no pyproject.toml do SEU pacote de ferramentas
[project.entry-points."ciby.tools"]
minhas_ferramentas = "meu_pacote.modulo:TOOLS"
```

Qualquer `pip install` desse pacote no mesmo ambiente já basta — o ciby
descobre sozinho via `importlib.metadata.entry_points(group="ciby.tools")`.

Garantias (em `ciby/plugins.py`):
- **Toda ferramenta carregada precisa herdar de `ciby.tools.base.Tool`** —
  é isso que garante que ela passa pelos MESMOS guardrails (escopo,
  aprovação humana, rate limit, auditoria, caderno, alerta de ruído) de
  qualquer ferramenta nativa. Um objeto que não herda de `Tool` é rejeitado
  com erro claro.
- **Um plugin nunca sobrescreve uma ferramenta nativa em silêncio** — se o
  nome colidir (ex.: um plugin tentando se chamar `exploit_sqli`), ele é
  ignorado e um aviso é logado; só com `allow_override=True` (uso avançado,
  não exposto por padrão) isso seria permitido.
- **Um plugin malformado não derruba os outros**: erro de import, classe
  errada, módulo sem `TOOLS` — tudo isso é logado e pulado, nunca propaga
  pra derrubar o carregamento do resto.
- `ciby tools-list` lista tudo (nativas + plugins); `ciby tool-run <nome>
  <alvo> [--param chave=valor]` roda qualquer uma pelo nome, mesmo sem ela
  ter um subcomando dedicado na CLI.

## Studio (painel web local)

Em vez de digitar cada comando, dá para rodar tudo por um dashboard no navegador:
configurar a engagement, disparar as 6 fases com um clique, ver vulnerabilidades e
o caderno de campo ao vivo, aprovar/negar ações pela tela em vez do terminal,
rodar qualquer ferramenta (nativa ou plugin) pela aba "Ferramentas", e
conversar com o orquestrador de IA — tudo numa aba só.

```bash
pip install 'ciby[studio]'   # extra opcional: fastapi + uvicorn
python -m ciby.cli studio    # abre em http://127.0.0.1:8765
```

Pontos de projeto:
- **É uma casca, não um motor novo**: toda ação do studio chama exatamente o
  mesmo `Tool.execute()` que a CLI usa — mesmo escopo, mesma auditoria, mesmo
  `Risk`/`Noise`, mesmo caderno. `Risk.INTRUSIVE` continua travado em
  `ApprovalPolicy`, não importa por onde a chamada entrou.
- **A engagement se carrega pela própria tela** (cole o conteúdo do
  `engagement.yaml`/`.json`), não pela flag `-c` — o studio não lê arquivo de
  config do disco por conta própria.
- **Sessão salva — volta de onde você parou**: ao carregar uma engagement,
  o studio salva o texto da config em `~/.ciby/studio_session.json`
  (permissão 600, mesmo padrão já usado para o token do NotebookLM). Se você
  fechar o navegador ou reiniciar `ciby studio`, a última engagement
  carregada volta sozinha — não precisa colar a config de novo. A aba ativa
  também fica lembrada (no navegador, via `localStorage`). Os dados em si
  (findings, caderno, auditoria) já eram arquivos próprios e nunca se
  perdiam; o que faltava persistir era só qual engagement estava carregada.
  Use "Esquecer esta engagement" na aba Configuração (ou `DELETE
  /api/engagement`) pra começar do zero de propósito.
- **Fila de aprovação em vez de prompt de terminal**: uma ação de risco
  ATIVO/INTRUSIVO fica parada (a thread da ação trava) até você clicar
  Aprovar/Negar na aba "Aprovações" — ela aparece lá e some de lá, em tempo
  real, via WebSocket (`/ws/events`).
- **Tudo roda em background**: cada ação dispara um job numa thread separada
  e devolve na hora; o progresso (passo iniciado, alerta de ruído, achado,
  aprovação pendente/decidida, job concluído) chega pelo mesmo WebSocket —
  por isso a tela de Vulnerabilidades e o Caderno se atualizam sozinhos.
- **Local, sem autenticação própria**: por padrão escuta só em `127.0.0.1`.
  Esta ferramenta executa ações de pentest reais — nunca exponha `--host` numa
  rede sem colocar autenticação/TLS na frente (proxy, túnel SSH, VPN).
- Frontend em HTML/CSS/JS puros (`ciby/studio/static/`), sem build step.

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

# 4b. Scanners de pentest: nmap + nuclei (registra findings automaticamente)
#     requer os binários instalados; nuclei vira findings no banco
python -m ciby.cli -c engagement.yaml scan app.acme.example
python -m ciby.cli -c engagement.yaml scan app.acme.example --wordlist /usr/share/wordlists/dirb/common.txt

# 4c. Correlação de CVE (NVD) a partir de um serviço identificado (ex.: pelo nmap)
#     opcional: export CIBY_NVD_API_KEY=... para limite maior de requisições
python -m ciby.cli -c engagement.yaml vuln-scan app.acme.example --product nginx --version 1.20.0

# 4d. Exploração ativa de SQLi — EXIGE --confirm E aprovação humana no terminal,
#     SEMPRE, mesmo com --yes (Risk.INTRUSIVE nunca é auto-aprovado, por design)
python -m ciby.cli -c engagement.yaml exploit-sqli "https://app.acme.example/busca?id=1" --confirm

# 4e. Exploração ativa de XSS refletido e SSRF — mesmo gate (--confirm + aprovação)
python -m ciby.cli -c engagement.yaml exploit-xss "https://app.acme.example/busca?q=1" --param q --confirm
python -m ciby.cli -c engagement.yaml exploit-ssrf "https://app.acme.example/fetch?url=1" --param url --confirm

# 4e2. Checagens OWASP Top 10:2025 (A01/A02/A03/A04/A05/A08/A10) via
#      `tool-run` — nativas, sem precisar de subcomando dedicado.
#      security_headers_check/cookie_flags_check/git_exposure_check/
#      cors_misconfig_check/dependency_scan/tls_config_check/sri_check são
#      passivos ou ativos; ssti_probe e command_injection_probe são
#      INTRUSIVE e exigem --confirm + aprovação.
python -m ciby.cli -c engagement.yaml tool-run security_headers_check https://app.acme.example/
python -m ciby.cli -c engagement.yaml tool-run git_exposure_check https://app.acme.example/
python -m ciby.cli -c engagement.yaml tool-run tls_config_check https://app.acme.example/
python -m ciby.cli -c engagement.yaml tool-run sri_check https://app.acme.example/
python -m ciby.cli -c engagement.yaml tool-run error_disclosure_probe https://app.acme.example/busca
python -m ciby.cli -c engagement.yaml tool-run ssti_probe "https://app.acme.example/render?name=x" --param param=name --confirm
python -m ciby.cli -c engagement.yaml tool-run dependency_scan https://app.acme.example/ \
    --param format=requirements --param manifest="$(cat requirements.txt)"

# 4f. Pós-exploração (assumed breach) — SOBRE UM HOST JÁ COMPROMETIDO (foothold).
#     Comandos FIXOS somente-leitura (allowlist); nunca comando arbitrário.
#     Exige --confirm E --acknowledge-foothold, além da aprovação humana.
python -m ciby.cli -c engagement.yaml postexploit 10.0.1.50 --check privesc \
    --ssh-user foothold --ssh-key ~/.ssh/id_test --confirm --acknowledge-foothold

# movimento lateral: cada alvo é validado contra o MESMO escopo da engagement
python -m ciby.cli -c engagement.yaml postexploit 10.0.1.50 --check lateral \
    --ssh-user foothold --lateral-targets "10.0.1.51:22,10.0.1.60:3389" \
    --confirm --acknowledge-foothold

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

## Integração com NotebookLM (Gemini Notebook)

Desde o fim de 2026 o Google oferece uma **API oficial** do Gemini Notebook
(ex-NotebookLM), em *public preview* (pre-GA). O `ciby` traz um cliente para
**puxar** dados (listar notebooks, ler fontes) e **empurrar** (adicionar o
relatório como fonte).

Restrições da API (confirme na doc oficial, pois é pre-GA):
- Serviço REST `https://notebook.googleapis.com` (v1); autenticação **OAuth 2.0**
  (não aceita API key).
- **Somente conta pessoal** do Google — contas Workspace recebem **403**.
- Conta que nunca acessou o NotebookLM recebe **404** ao criar notebook.
- Há também um **MCP remoto oficial** (`notebook.googleapis.com/mcp`) que você
  pode plugar direto no Claude Code / Cursor.

**Login OAuth (uma vez só).** Ter o app do Gemini não basta — a API precisa de
uma credencial OAuth do seu projeto no Google Cloud:

1. No Google Cloud, crie uma credencial OAuth do tipo **Desktop app** e baixe o
   `client_secrets.json` (habilite a Gemini Notebook API no projeto).
2. Autorize uma vez (abre o navegador, você clica em "permitir"):

```bash
pip install "ciby[notebooklm]"   # google-auth + google-auth-oauthlib
python -m ciby.cli nlm-login --client-secrets client_secrets.json
# → token salvo em ~/.ciby/nlm_token.json (renovado sozinho depois)
```

3. Pronto — agora é só pedir os notebooks que quiser:

```bash
python -m ciby.cli nlm-list                      # seus notebooks (pega os IDs)
python -m ciby.cli nlm-sources <notebook_id>     # fontes de um notebook
python -m ciby.cli nlm-push-report <notebook_id> https://.../relatorio.html
```

(Alternativa sem login: `export CIBY_NLM_TOKEN="<access token>"`.)

> ⚠️ A API é pre-GA: caminhos e escopo OAuth podem mudar. Confirme em
> https://developers.google.com/notebook/reference/rest antes de usar em produção.
> O cliente foi feito com camada HTTP injetável e testado sem rede/token.

## Roadmap

- [x] IA ligada (orquestrador de tool-calling da Claude)
- [x] OSINT restrito ao escopo (subdomínios via CT + vazamentos por domínio)
- [x] Banco de findings (SQLite) com severidade/CVSS e evidência
- [x] Geração de relatório (Markdown) — insumo para o NotebookLM
- [x] Verificação da janela de tempo (start/end) da engagement
- [x] Integração NotebookLM (pull/push via API oficial)
- [x] Scanners externos (nmap, nuclei, gobuster) com segurança embutida
- [x] Auto-registro de findings a partir do nuclei
- [x] Correlação de CVE por serviço (NVD) com auto-registro de findings
- [x] Exploração ativa de SQLi (sqlmap) sob aprovação intrusiva obrigatória
- [x] Mais wrappers de exploração (XSS refletido, SSRF) sob o mesmo gate intrusivo
- [x] Conversão do relatório para PDF (`report -o relatorio.pdf`)
- [x] Isolamento em container Docker para scanners/exploração (`--docker`)
- [x] Rate limiting / controle de blast radius por alvo (opt-in via config)
- [x] Pós-exploração (assumed breach): privesc/persistência/lateral — allowlist
- [x] Vulnerabilidades em destaque no console durante o ataque (`ciby/console.py`)
- [x] Caderno de campo: registro automático e ao vivo de passos e findings (`ciby/notebook.py`)
- [x] Alerta de ruído (`Noise`) antes de ações que podem disparar IDS/IPS/WAF/SIEM
- [x] Findings e caderno ligados por padrão em `Engagement.from_config` (antes só a CLI amarrava o banco de findings manualmente — o orquestrador de IA nunca via os próprios achados)
- [x] Studio: painel web local (`ciby studio`, extra `pip install 'ciby[studio]'`) —
      as 6 fases por clique, vulnerabilidades e caderno ao vivo, fila de
      aprovação humana pela tela, chat com o orquestrador de IA; tudo sobre os
      mesmos guardrails do core via `ciby/events.py`
- [x] Sistema de plugins (`ciby/plugins.py`): ferramenta nova sem editar o
      core — pasta `plugins_dir`/`CIBY_PLUGINS_DIR` ou entry point do grupo
      `ciby.tools`; `ciby tools-list`/`ciby tool-run` e a aba "Ferramentas"
      do studio expõem qualquer uma automaticamente
- [x] Sessão do studio persistida (`ciby/studio/session.py`): a engagement
      carregada volta sozinha ao reabrir `ciby studio` ou a aba do navegador
      — "de onde você parou"; `~/.ciby/studio_session.json` (permissão 600)
- [x] Checagens derivadas do OWASP Top 10:2025: cabeçalhos de segurança e
      flags de cookie (A02), exposição de `.git`/`.env`/backup e CORS mal
      configurado (A01), SSTI e command injection sob gate intrusivo (A05),
      e dependências vulneráveis via OSV.dev (A03) — `ciby/tools/webchecks.py`
      e `ciby/tools/supplychain.py`
- [x] Hardening adicional OWASP Top 10:2025: TLS fraco/certificado
      expirando (A04), scripts de terceiro sem Subresource Integrity (A08),
      vazamento de stack trace em erro (A10) — `ciby/tools/hardening.py`.
      A06 (Design Inseguro), A07 (Falhas de Autenticação) e A09 (Registro e
      Alerta) ficam fora de propósito: não dá pra testar de fora com
      segurança sem conhecer o fluxo de login/log do cliente
- [ ] Modo agente com fases (recon → enum → exploit → report), orquestrando
      as 6 fases automaticamente a partir de um objetivo em linguagem natural
