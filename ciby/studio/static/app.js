// ciby studio — frontend puro (sem build step). Fala com a API em /api/*
// e acompanha tudo em tempo real via WebSocket em /ws/events.

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `erro HTTP ${res.status}`);
  }
  return data;
}

// --- abas ---------------------------------------------------------
// A aba ativa fica em localStorage (só preferência de UI do navegador,
// não é dado sensível) — reabrir a página volta pra onde você estava.

function activateTab(name) {
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${name}`));
  localStorage.setItem("ciby.studio.activeTab", name);
  if (name === "findings") refreshFindings();
  if (name === "notebook") refreshNotebook();
  if (name === "approvals") refreshApprovals();
  if (name === "tools") refreshTools();
}

$$("#tabs button").forEach((btn) => {
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
});

// --- status bar ---------------------------------------------------

async function refreshStatus() {
  try {
    const st = await api("GET", "/api/engagement");
    if (!st.loaded) {
      $("#status-bar").textContent = "nenhuma engagement carregada";
      return;
    }
    $("#status-bar").textContent =
      `${st.name} — cliente: ${st.client || "?"} — janela: ${st.window_status} — ` +
      `caderno: ${st.has_notebook ? "on" : "off"} — findings: ${st.has_findings_db ? "on" : "off"}`;
  } catch (e) {
    $("#status-bar").textContent = "erro ao consultar status: " + e.message;
  }
}

// --- configuração --------------------------------------------------

$("#btn-load-engagement").addEventListener("click", async () => {
  const out = $("#config-result");
  out.textContent = "carregando...";
  try {
    const result = await api("POST", "/api/engagement", {
      config: $("#config-text").value,
      auto_approve_active: $("#auto-approve-active").checked,
    });
    out.textContent = JSON.stringify(result, null, 2);
    refreshStatus();
  } catch (e) {
    out.textContent = "ERRO: " + e.message;
  }
});

$("#btn-forget-engagement").addEventListener("click", async () => {
  if (!confirm("Esquecer a engagement carregada e a sessão salva em disco?")) return;
  try {
    await api("DELETE", "/api/engagement");
    $("#config-text").value = "";
    $("#config-result").textContent = "engagement esquecida.";
    refreshStatus();
  } catch (e) {
    $("#config-result").textContent = "ERRO: " + e.message;
  }
});

async function restoreConfigTextarea() {
  try {
    const { config } = await api("GET", "/api/engagement/config");
    if (config) $("#config-text").value = config;
  } catch {
    // sem sessão salva — tela fica em branco mesmo, sem problema
  }
}

// --- execução --------------------------------------------------------

function logRun(text, cls) {
  const el = document.createElement("div");
  el.className = "log-line" + (cls ? " " + cls : "");
  el.textContent = text;
  const log = $("#run-log");
  log.prepend(el);
}

$$("#tab-run [data-action]").forEach((btn) => {
  btn.addEventListener("click", () => runAction(btn.dataset.action));
});

async function runAction(action) {
  let path, body;
  switch (action) {
    case "recon":
      path = "/api/actions/recon";
      body = { target: $("#target-basic").value };
      break;
    case "osint":
      path = "/api/actions/osint";
      body = { target: $("#target-basic").value };
      break;
    case "scan":
      path = "/api/actions/scan";
      body = {
        target: $("#target-scan").value,
        wordlist: $("#scan-wordlist").value,
        docker: $("#scan-docker").checked,
      };
      break;
    case "vuln-scan":
      path = "/api/actions/vuln-scan";
      body = {
        target: $("#target-vuln").value,
        product: $("#vuln-product").value,
        version: $("#vuln-version").value,
      };
      break;
    case "exploit-xss":
      path = "/api/actions/exploit/xss";
      body = { target: $("#target-exploit").value, param: $("#exploit-param").value };
      break;
    case "exploit-ssrf":
      path = "/api/actions/exploit/ssrf";
      body = { target: $("#target-exploit").value, param: $("#exploit-param").value };
      break;
    case "exploit-sqli":
      path = "/api/actions/exploit/sqli";
      body = { target: $("#target-exploit").value, data: $("#sqli-data").value };
      break;
    case "postexploit":
      path = "/api/actions/postexploit";
      body = {
        host: $("#postexploit-host").value,
        check: $("#postexploit-check").value,
        ssh_user: $("#postexploit-user").value,
        ssh_key: $("#postexploit-key").value,
        lateral_targets: $("#postexploit-lateral").value,
        acknowledge_foothold: $("#postexploit-ack").checked,
      };
      break;
    case "report":
      path = "/api/report";
      body = { output: $("#report-output").value };
      break;
    default:
      return;
  }
  try {
    logRun(`→ disparando ${action}...`);
    await api("POST", path, body);
  } catch (e) {
    logRun(`✗ ${action}: ${e.message}`, "error");
  }
}

// --- ferramentas (nativas + plugins) -----------------------------------

$("#btn-refresh-tools").addEventListener("click", refreshTools);

async function refreshTools() {
  const list = $("#tools-list");
  try {
    const items = await api("GET", "/api/tools");
    list.innerHTML = "";
    for (const t of items) {
      const div = document.createElement("div");
      div.className = "card";
      div.innerHTML = `<strong>${escapeHtml(t.name)}</strong> — risco ${escapeHtml(t.risk)}, ruído ${escapeHtml(t.noise)}<br>
        <span class="hint">${escapeHtml(t.description || "")}</span>`;
      list.appendChild(div);
    }
  } catch (e) {
    list.textContent = "erro: " + e.message;
  }
}

$("#btn-tool-run").addEventListener("click", async () => {
  const name = $("#tool-run-name").value.trim();
  const target = $("#tool-run-target").value.trim();
  const rawParams = $("#tool-run-params").value.trim();
  let params = {};
  if (rawParams) {
    try {
      params = JSON.parse(rawParams);
    } catch (e) {
      alert("parâmetros inválidos (precisa ser JSON): " + e.message);
      return;
    }
  }
  try {
    const result = await api("POST", `/api/actions/tool/${encodeURIComponent(name)}`, {
      target, ...params,
    });
    logRun(`→ disparando ${name}... (job ${result.job_id})`);
  } catch (e) {
    logRun(`✗ ${name}: ${e.message}`, "error");
  }
});

// --- vulnerabilidades --------------------------------------------------

$("#btn-refresh-findings").addEventListener("click", refreshFindings);

function sevClass(sev) {
  return (sev || "info").toLowerCase();
}

async function refreshFindings() {
  const list = $("#findings-list");
  try {
    const items = await api("GET", "/api/findings");
    list.innerHTML = "";
    if (!items.length) {
      list.innerHTML = '<p class="hint">nenhum achado ainda.</p>';
      return;
    }
    for (const f of items.slice().reverse()) {
      const div = document.createElement("div");
      div.className = `finding ${sevClass(f.severity)}`;
      div.innerHTML = `<span class="sev">${f.severity}</span> — <strong>${escapeHtml(f.title)}</strong><br>
        alvo: ${escapeHtml(f.target)} ${f.cvss ? "· CVSS " + f.cvss : ""} ${f.cwe ? "· " + escapeHtml(f.cwe) : ""}<br>
        <span class="hint">${escapeHtml(f.description || "")}</span>`;
      list.appendChild(div);
    }
  } catch (e) {
    list.textContent = "erro: " + e.message;
  }
}

function escapeHtml(s) {
  const d = document.createElement("div");
  d.textContent = s == null ? "" : String(s);
  return d.innerHTML;
}

// --- caderno de campo ----------------------------------------------

$("#btn-refresh-notebook").addEventListener("click", refreshNotebook);

async function refreshNotebook() {
  const view = $("#notebook-view");
  try {
    const { markdown } = await api("GET", "/api/notebook");
    view.textContent = markdown || "(caderno vazio)";
    view.scrollTop = view.scrollHeight;
  } catch (e) {
    view.textContent = "erro: " + e.message;
  }
}

// --- aprovações --------------------------------------------------------

async function refreshApprovals() {
  const list = $("#approvals-list");
  try {
    const items = await api("GET", "/api/approvals");
    updateApprovalsBadge(items.length);
    list.innerHTML = "";
    if (!items.length) {
      list.innerHTML = '<p class="hint">nada pendente.</p>';
      return;
    }
    for (const a of items) {
      list.appendChild(approvalCard(a));
    }
  } catch (e) {
    list.textContent = "erro: " + e.message;
  }
}

function approvalCard(a) {
  const div = document.createElement("div");
  div.className = "approval";
  div.id = `approval-${a.id}`;
  div.innerHTML = `
    <div><strong>${escapeHtml(a.tool)}</strong> — risco ${escapeHtml(a.risk).toUpperCase()}</div>
    <div>alvo: ${escapeHtml(a.target)}</div>
    <div class="hint">${escapeHtml(a.description || "")}</div>
    <div class="actions">
      <button class="approve">Aprovar</button>
      <button class="deny">Negar</button>
    </div>`;
  div.querySelector(".approve").addEventListener("click", () => decide(a.id, true));
  div.querySelector(".deny").addEventListener("click", () => decide(a.id, false));
  return div;
}

async function decide(id, approved) {
  try {
    await api("POST", `/api/approvals/${id}/decide`, { approved });
    const el = $(`#approval-${id}`);
    if (el) el.remove();
  } catch (e) {
    alert("erro ao decidir: " + e.message);
  }
}

function updateApprovalsBadge(n) {
  const badge = $("#approvals-badge");
  badge.textContent = String(n);
  badge.hidden = n === 0;
}

// --- chat ------------------------------------------------------------

function logChat(who, text) {
  const el = document.createElement("div");
  el.className = "log-line";
  el.innerHTML = `<strong>${who}:</strong> ${escapeHtml(text)}`;
  $("#chat-log").appendChild(el);
  $("#chat-log").scrollTop = $("#chat-log").scrollHeight;
}

$("#btn-chat-send").addEventListener("click", async () => {
  const input = $("#chat-input");
  const text = input.value.trim();
  if (!text) return;
  logChat("você", text);
  input.value = "";
  try {
    await api("POST", "/api/chat", { message: text });
  } catch (e) {
    logChat("erro", e.message);
  }
});

// --- websocket de eventos ao vivo --------------------------------------

function connectEvents() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/events`);
  ws.onmessage = (msg) => {
    let ev;
    try {
      ev = JSON.parse(msg.data);
    } catch {
      return;
    }
    handleEvent(ev);
  };
  ws.onclose = () => setTimeout(connectEvents, 2000);
}

function handleEvent(ev) {
  switch (ev.kind) {
    case "engagement_loaded":
      refreshStatus();
      break;
    case "alert":
      logRun(`⚠ RUÍDO (${ev.noise}) — ${ev.tool} em ${ev.target}: ${ev.message || ""}`, "alert");
      break;
    case "refused":
      logRun(`✗ recusado — ${ev.tool} em ${ev.target}: ${ev.reason}`, "error");
      break;
    case "step_started":
      logRun(`→ ${ev.tool} em ${ev.target} (risco ${ev.risk})...`);
      break;
    case "step_result":
      logRun(
        `${ev.status === "ok" ? "✓" : "✗"} ${ev.tool} em ${ev.target}: ${ev.status}` +
          (ev.error ? " — " + ev.error : ""),
        ev.status === "ok" ? "ok" : "error"
      );
      break;
    case "finding":
      refreshFindings();
      if ($("#tab-findings").classList.contains("active")) refreshFindings();
      logRun(`🔴 achado: [${ev.severity}] ${ev.title} em ${ev.target}`, "error");
      break;
    case "approval_queued":
      refreshApprovals();
      break;
    case "approval_decided":
      refreshApprovals();
      break;
    case "job_finished":
      if (ev.name === "chat") {
        logChat("ciby", ev.ok ? ev.result : "erro: " + ev.error);
      } else {
        logRun(`■ job ${ev.name} finalizado (${ev.ok ? "ok" : "erro: " + ev.error})`);
        if (ev.name === "report" && ev.ok) logRun(`   relatório em: ${ev.result.path}`);
      }
      if ($("#tab-notebook").classList.contains("active")) refreshNotebook();
      break;
    default:
      break;
  }
}

refreshStatus();
restoreConfigTextarea();
connectEvents();

const savedTab = localStorage.getItem("ciby.studio.activeTab");
if (savedTab && $(`#tab-${savedTab}`)) activateTab(savedTab);
