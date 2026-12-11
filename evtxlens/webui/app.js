"use strict";

/* ------------------------------------------------------------------ helpers */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const esc = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

const fmtTs = (ts) => (ts ? String(ts).replace("T", " ").replace("Z", "").slice(0, 19) : "—");
const fmtNum = (n) => (n === null || n === undefined ? "0" : Number(n).toLocaleString());
const clip = (text, n = 70) => {
  const s = String(text ?? "");
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
};

const state = { query: "", offset: 0, limit: 100, total: 0, eventId: null, eventIds: [] };

function toast(message, isError = false) {
  const el = $("#toast");
  el.textContent = message;
  el.classList.toggle("err", isError);
  el.classList.remove("hidden");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.add("hidden"), 4200);
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = body.detail || JSON.stringify(body);
    } catch (_) { /* keep statusText */ }
    throw new Error(detail);
  }
  return response.json();
}

/* --------------------------------------------------------------------- tabs */
$$("#tabs .tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    $$("#tabs .tab").forEach((t) => t.classList.toggle("active", t === tab));
    $$(".view").forEach((view) => view.classList.remove("active"));
    const view = $("#view-" + tab.dataset.view);
    if (view) view.classList.add("active");
    if (tab.dataset.view === "files") loadFiles();
    if (tab.dataset.view === "rules" && !$("#rules-list").dataset.loaded) runRules();
  });
});

/* ------------------------------------------------------------------- status */
async function loadHealth() {
  try {
    const health = await api("/api/health");
    $("#pill-events").textContent = `${fmtNum(health.events)} events`;
    const pill = $("#pill-ai");
    const ai = health.ai || {};
    if (!ai.enabled) {
      pill.textContent = "AI off";
      pill.className = "pill";
      $("#ai-detail").textContent = "disabled by configuration";
    } else if (ai.available && ai.model_installed) {
      pill.textContent = "AI local · ready";
      pill.className = "pill ok";
      $("#ai-detail").textContent = `${ai.model} @ ${ai.url}`;
    } else if (ai.available) {
      pill.textContent = "AI local · model missing";
      pill.className = "pill warn";
      $("#ai-detail").textContent = `pull with: ollama pull ${ai.model}`;
    } else {
      pill.textContent = "AI local · unreachable";
      pill.className = "pill warn";
      $("#ai-detail").textContent = ai.detail || "";
    }
  } catch (err) {
    toast("health check failed: " + err.message, true);
  }
}

/* ------------------------------------------------------------------ overview */
async function loadStats() {
  const stats = await api("/api/stats");
  const o = stats.overview;
  $("#stat-events").textContent = fmtNum(o.events);
  $("#stat-hosts").textContent = fmtNum(o.hosts);
  $("#stat-users").textContent = fmtNum(o.users);
  $("#stat-ips").textContent = fmtNum(o.ips);
  $("#stat-ids").textContent = fmtNum(o.event_ids);
  $("#stat-size").textContent =
    o.db_bytes > 1048576 ? (o.db_bytes / 1048576).toFixed(1) + " MB" : Math.round((o.db_bytes || 0) / 1024) + " KB";
  $("#stat-range").textContent = o.events
    ? `${fmtTs(o.first_seen)}  →  ${fmtTs(o.last_seen)}   ·   ${fmtNum(o.files)} file(s)`
    : "no data yet — ingest an .evtx file";
  $("#pill-files").textContent = `${fmtNum(o.files)} files`;

  const tbody = $("#top-eventids tbody");
  tbody.innerHTML = stats.event_ids.length
    ? stats.event_ids.map((row) => `
      <tr data-eid="${row.event_id}">
        <td class="mono">${row.event_id}</td>
        <td>${esc(row.action_label)}</td>
        <td class="hint">${esc(row.category)}</td>
        <td class="num">${fmtNum(row.count)}</td>
      </tr>`).join("")
    : '<tr><td colspan="4" class="empty">no events</td></tr>';

  renderEventIdOptions(stats.event_ids);

  const sevMax = Math.max(1, ...stats.severity.map((s) => s.count));
  const names = { 0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical" };
  $("#severity-bars").innerHTML = [0, 1, 2, 3, 4].map((sev) => {
    const row = stats.severity.find((s) => s.severity === sev) || { count: 0 };
    return `<div class="bar sev-${sev}">
      <span class="label">${names[sev]}</span>
      <span class="track"><span class="fill" style="width:${(row.count / sevMax) * 100}%"></span></span>
      <span class="count">${fmtNum(row.count)}</span>
    </div>`;
  }).join("");

  $("#top-users").innerHTML = stats.users.length
    ? stats.users.map((u) => `<div class="item" data-pivot="user" data-value="${esc(u.value)}">
        <span>${esc(u.value)}</span><span class="mono">${fmtNum(u.count)}</span></div>`).join("")
    : '<p class="hint">no users extracted</p>';
  $("#top-ips").innerHTML = stats.ips.length
    ? stats.ips.map((u) => `<div class="item" data-pivot="src_ip" data-value="${esc(u.value)}">
        <span class="mono">${esc(u.value)}</span><span class="mono">${fmtNum(u.count)}</span></div>`).join("")
    : '<p class="hint">no source IPs extracted</p>';

  loadTimeline();
}

function renderEventIdOptions(rows) {
  state.eventIds = rows || [];
  const options = $("#eventid-options");
  if (options) {
    options.innerHTML = state.eventIds
      .map((r) => `<option value="${r.event_id}">${esc(r.action_label || "")} · ${fmtNum(r.count)}</option>`)
      .join("");
  }
  const chips = $("#eventid-chips");
  if (chips) {
    chips.innerHTML = state.eventIds.slice(0, 14).map((r) =>
      `<button class="chip" data-eid="${r.event_id}">${r.event_id} · ${fmtNum(r.count)}</button>`
    ).join("");
  }
  const hint = $("#eventid-hint");
  if (hint) {
    hint.textContent = state.eventIds.length
      ? `${fmtNum(state.eventIds.length)} event ID${state.eventIds.length === 1 ? "" : "s"} in the current index — click one to explore.`
      : "No data yet. Upload an .evtx file on the Overview tab first.";
  }
}

async function loadTimeline() {
  try {
    const data = await api("/api/timeline?bucket=hour");
    const buckets = data.buckets;
    if (!buckets.length) { $("#timeline").innerHTML = ""; return; }
    const max = Math.max(...buckets.map((b) => b.count), 1);
    $("#timeline").innerHTML = buckets.slice(-120).map((b) =>
      `<div class="tb" title="${esc(b.bucket)}:  ${fmtNum(b.count)} events · ${fmtNum(b.failures)} failures"
            style="height:${Math.max(3, (b.count / max) * 100)}%"></div>`).join("");
  } catch (_) { /* ignore */ }
}

/* ------------------------------------------------------------------- ingest */
const bytes = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + " MB"
  : n >= 1024 ? (n / 1024).toFixed(0) + " KB" : (n || 0) + " B");

function ingestProgress(title, percent) {
  const box = $("#ingest-result");
  box.classList.remove("hidden");
  box.innerHTML = `
    <p class="hint" id="ingest-phase">${esc(title)}</p>
    <progress id="ingest-bar" max="100" ${percent == null ? "" : `value="${Math.round(percent)}"`} style="width:100%;height:10px"></progress>`;
}

function ingestFailed(message) {
  const box = $("#ingest-result");
  box.classList.remove("hidden");
  box.innerHTML = `<p class="note">ingest failed: ${esc(message)}</p>`;
  toast("ingest failed: " + message, true);
  const input = $("#file-input");
  if (input) input.disabled = false;
}

async function watchJob(jobId) {
  for (;;) {
    const job = await api("/api/ingest/job/" + encodeURIComponent(jobId));
    if (job.state === "error") { ingestFailed(job.error || "ingest error"); return; }
    if (job.state === "done") { finishIngest(job.result || job); return; }
    const title = job.state === "queued"
      ? "queued…"
      : `parsing ${job.file} — ${fmtNum(job.records)} records read, ${fmtNum(job.inserted)} new`;
    ingestProgress(title, null);
    await new Promise((resolve) => setTimeout(resolve, 800));
  }
}

async function finishIngest(result) {
  renderIngestResult(result);
  toast(`${fmtNum(result.records)} records · ${fmtNum(result.inserted)} new events indexed`);
  const input = $("#file-input");
  if (input) { input.disabled = false; input.value = ""; }
  await Promise.all([loadStats(), loadHealth()]);
  loadFiles();
}

async function uploadFile(file) {
  const input = $("#file-input");
  if (!file) return;
  if (input) input.disabled = true;
  ingestProgress(`uploading ${file.name} — ${bytes(file.size)}`, 0);
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/ingest/upload?filename=" + encodeURIComponent(file.name));
  xhr.setRequestHeader("Content-Type", "application/octet-stream");
  xhr.upload.onprogress = (e) => {
    if (!e.lengthComputable) return;
    ingestProgress(`uploading ${file.name} — ${bytes(e.loaded)} / ${bytes(e.total)}`,
      (e.loaded / e.total) * 100);
  };
  xhr.onerror = () => ingestFailed("network error while uploading");
  xhr.onload = async () => {
    let data = null;
    try { data = JSON.parse(xhr.responseText); } catch (_) { /* ignore */ }
    if (xhr.status >= 400) {
      ingestFailed((data && data.detail) || xhr.statusText || `HTTP ${xhr.status}`);
      return;
    }
    if (!data) { ingestFailed("empty response from server"); return; }
    if (data.job_id) {
      ingestProgress(`parsing ${file.name}…`, null);
      try { await watchJob(data.job_id); }
      catch (err) { ingestFailed(err.message); }
    } else {
      finishIngest(data);
    }
  };
  xhr.send(file);
}

function renderIngestResult(result) {
  const box = $("#ingest-result");
  box.classList.remove("hidden");
  box.innerHTML = `
    <div class="statgrid" style="margin-bottom:10px">
      <div class="stat"><span>${fmtNum(result.records)}</span><label>records</label></div>
      <div class="stat"><span>${fmtNum(result.inserted)}</span><label>new</label></div>
      <div class="stat"><span>${fmtNum(result.skipped)}</span><label>skipped</label></div>
    </div>
    <p class="hint">${esc(result.status)} · ${esc(result.file)} · ${esc(result.channel || "unknown channel")}</p>
    <p class="hint mono">sha256 ${esc(result.sha256 || "")}</p>`;
}

const dropzone = $("#dropzone");
["dragenter", "dragover"].forEach((evt) =>
  dropzone.addEventListener(evt, (e) => { e.preventDefault(); dropzone.classList.add("drag"); }));
["dragleave", "drop"].forEach((evt) =>
  dropzone.addEventListener(evt, (e) => { e.preventDefault(); dropzone.classList.remove("drag"); }));
dropzone.addEventListener("drop", (e) => uploadFile(e.dataTransfer.files[0]));
$("#file-input").addEventListener("change", (e) => uploadFile(e.target.files[0]));
$("#upload-shortcut").addEventListener("click", () => {
  $$("#tabs .tab").forEach((t) => t.classList.toggle("active", t.dataset.view === "overview"));
  $$(".view").forEach((v) => v.classList.remove("active"));
  $("#view-overview").classList.add("active");
  dropzone.scrollIntoView({ behavior: "smooth", block: "center" });
  $("#file-input").click();
});

$("#path-ingest").addEventListener("click", async () => {
  const path = $("#path-input").value.trim();
  if (!path) return;
  ingestProgress(`ingesting ${path}…`, null);
  try {
    const result = await api("/api/ingest/path", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
    if (result.job_id) await watchJob(result.job_id);
    else await finishIngest(result);
  } catch (err) {
    ingestFailed(err.message);
  }
});

/* ------------------------------------------------------------------- search */
function renderSearch(data) {
  state.total = data.total || 0;
  const tbody = $("#search-results tbody");
  tbody.innerHTML = data.events.length
    ? data.events.map((row) => `
      <tr data-uid="${esc(row.uid)}">
        <td class="mono">${fmtTs(row.ts_utc)}</td>
        <td class="mono">${row.event_id}</td>
        <td>${esc(row.action_label)}</td>
        <td>${esc(row.user_name || "—")}</td>
        <td class="mono">${esc(row.src_ip || "—")}</td>
        <td>${esc(row.computer || "—")}</td>
        <td><span class="pill ${row.outcome === "failure" ? "sev4" : row.outcome === "success" ? "sev2" : ""}">${esc(row.outcome)}</span></td>
      </tr>`).join("")
    : '<tr><td colspan="7" class="empty">no matching events</td></tr>';
  const start = state.total ? state.offset + 1 : 0;
  const end = Math.min(state.offset + state.limit, state.total);
  $("#search-count").textContent =
    `${fmtNum(state.total)} match${state.total === 1 ? "" : "es"} · showing ${fmtNum(start)}–${fmtNum(end)}`;
  $("#page-label").textContent = `page ${Math.floor(state.offset / state.limit) + 1}`;
  $("#prev-page").disabled = state.offset <= 0;
  $("#next-page").disabled = state.offset + state.limit >= state.total;
  const q = encodeURIComponent(state.query);
  $("#export-json").href = `/api/export?format=json&q=${q}`;
  $("#export-csv").href = `/api/export?format=csv&q=${q}`;
  $("#export-ndjson").href = `/api/export?format=ndjson&q=${q}`;
}

async function runSearch(reset = true) {
  if (reset) state.offset = 0;
  state.query = $("#search-input").value.trim();
  try {
    const data = await api(
      `/api/events?q=${encodeURIComponent(state.query)}&limit=${state.limit}` +
      `&offset=${state.offset}&sort=${encodeURIComponent($("#search-sort").value)}`,
    );
    renderSearch(data);
  } catch (err) {
    toast("search failed: " + err.message, true);
  }
}

$("#search-form").addEventListener("submit", (e) => { e.preventDefault(); runSearch(true); });
$("#prev-page").addEventListener("click", () => { state.offset = Math.max(0, state.offset - state.limit); runSearch(false); });
$("#next-page").addEventListener("click", () => { state.offset += state.limit; runSearch(false); });
$("#search-sort").addEventListener("change", () => runSearch(true));

const SEARCH_CHIPS = [
  "event_id:4625",
  "action:logon_granted",
  "outcome:failure",
  'cmdline:"-enc"',
  "severity>=3",
  "event_id:4624 AND logon_type:10",
];
$("#search-chips").innerHTML = SEARCH_CHIPS.map((q) =>
  `<button class="chip" data-query="${esc(q)}">${esc(q)}</button>`).join("");
$("#search-chips").addEventListener("click", (e) => {
  const chip = e.target.closest("[data-query]");
  if (!chip) return;
  $("#search-input").value = chip.dataset.query;
  runSearch(true);
});

$("#search-results").addEventListener("click", (e) => {
  const row = e.target.closest("[data-uid]");
  if (row) openEvent(row.dataset.uid);
});

$("#ai-translate").addEventListener("click", async () => {
  const text = $("#search-input").value.trim();
  if (!text) return;
  try {
    const result = await api("/api/ai/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    if (!result.available) {
      toast(result.reason || "local AI unavailable", true);
      return;
    }
    $("#search-input").value = result.filter || text;
    toast(`${result.explanation || "translated"} · ${fmtNum(result.matches)} matches`);
    runSearch(true);
  } catch (err) {
    toast("AI translate failed: " + err.message, true);
  }
});

$("#top-eventids").addEventListener("click", (e) => {
  const row = e.target.closest("[data-eid]");
  if (row) openEventId(parseInt(row.dataset.eid, 10));
});

document.addEventListener("click", (e) => {
  const pivot = e.target.closest("[data-pivot]");
  if (!pivot) return;
  const field = pivot.dataset.pivot;
  const value = pivot.dataset.value;
  const term = /[\s"]/.test(value) ? `"${value.replace(/"/g, '\\"')}"` : value;
  $("#search-input").value = `${field}:${term}`;
  $$("#tabs .tab").forEach((t) => t.classList.toggle("active", t.dataset.view === "search"));
  $$(".view").forEach((v) => v.classList.remove("active"));
  $("#view-search").classList.add("active");
  runSearch(true);
});

/* ------------------------------------------------------------------ event ID */
async function openEventId(eventId) {
  $("#eventid-input").value = eventId;
  state.eventId = eventId;
  $$("#tabs .tab").forEach((t) => t.classList.toggle("active", t.dataset.view === "eventid"));
  $$(".view").forEach((v) => v.classList.remove("active"));
  $("#view-eventid").classList.add("active");
  const body = $("#eventid-body");
  body.classList.add("hidden");
  try {
    const [summary, related] = await Promise.all([
      api(`/api/eventid/${eventId}/summary`),
      api(`/api/eventid/${eventId}/related?window=15`),
    ]);
    if (!summary.total) {
      const available = state.eventIds.length
        ? " Try one of the Event IDs shown above."
        : " Upload an .evtx file on the Overview tab first.";
      $("#eventid-hint").textContent =
        `Event ID ${eventId} has no events in the current index.${available}`;
      $("#eid-events tbody").innerHTML =
        '<tr><td colspan="6" class="empty">no events with this ID</td></tr>';
      return;
    }
    renderEventId(summary, related);
    body.classList.remove("hidden");
    loadEventIdEvents(eventId);
  } catch (err) {
    toast("event id lookup failed: " + err.message, true);
  }
}

function renderEventId(s, related) {
  const card = (value, label) => `<div class="stat"><span>${value}</span><label>${label}</label></div>`;
  $("#eventid-stats").innerHTML = [
    card(fmtNum(s.total), "events"),
    card(fmtNum(s.unique_users), "users"),
    card(fmtNum(s.unique_ips), "source IPs"),
    card(fmtNum(s.unique_hosts), "hosts"),
    card(fmtNum(s.failures), "failures"),
    card(`<span style="font-size:13px">${esc(fmtTs(s.first_seen))}</span>`, "first seen"),
    card(`<span style="font-size:13px">${esc(fmtTs(s.last_seen))}</span>`, "last seen"),
  ].join("");

  const userRows = s.users.map((u) => `<tr data-pivot="user" data-value="${esc(u.value)}">
      <td>${esc(u.value)}</td><td class="num">${fmtNum(u.count)}</td>
      <td class="mono">${fmtTs(u.first_seen)}</td><td class="mono">${fmtTs(u.last_seen)}</td></tr>`).join("");
  $("#eid-users tbody").innerHTML = userRows || '<tr><td colspan="4" class="empty">no usernames</td></tr>';

  const ipRows = s.ips.map((u) => `<tr data-pivot="src_ip" data-value="${esc(u.value)}">
      <td class="mono">${esc(u.value)}</td><td class="num">${fmtNum(u.count)}</td>
      <td class="mono">${fmtTs(u.first_seen)}</td><td class="mono">${fmtTs(u.last_seen)}</td></tr>`).join("");
  $("#eid-ips tbody").innerHTML = ipRows || '<tr><td colspan="4" class="empty">no source IPs</td></tr>';

  $("#eid-actions tbody").innerHTML = s.actions.map((a) => `<tr>
      <td>${esc(a.action_label)}</td>
      <td><span class="pill ${a.outcome === "failure" ? "sev4" : a.outcome === "success" ? "sev2" : ""}">${esc(a.outcome)}</span></td>
      <td class="hint">${esc(a.category)}</td><td class="num">${fmtNum(a.count)}</td></tr>`).join("")
    || '<tr><td colspan="4" class="empty">no actions</td></tr>';

  $("#eid-hosts tbody").innerHTML = s.hosts.map((h) => `<tr data-pivot="host" data-value="${esc(h.value)}">
      <td>${esc(h.value)}</td><td class="num">${fmtNum(h.count)}</td>
      <td class="mono">${fmtTs(h.first_seen)}</td><td class="mono">${fmtTs(h.last_seen)}</td></tr>`).join("")
    || '<tr><td colspan="4" class="empty">no hosts</td></tr>';

  $("#eid-related").innerHTML = related.co_events.length
    ? related.co_events.map((c) => `<div class="item" data-eid="${c.event_id}">
        <span><span class="mono">${c.event_id}</span> · ${esc(c.action_label)}</span>
        <span class="muted">${esc(c.category)} · ${fmtNum(c.count)} linked</span></div>`).join("")
    : '<p class="hint">no correlated events within ±15 minutes</p>';
}

async function loadEventIdEvents(eventId) {
  try {
    const data = await api(`/api/events?q=event_id%3A${eventId}&limit=100&sort=ts_desc`);
    $("#eid-events tbody").innerHTML = data.events.map((row) => `
      <tr data-uid="${esc(row.uid)}">
        <td class="mono">${fmtTs(row.ts_utc)}</td><td class="mono">${row.event_id}</td>
        <td>${esc(row.action_label)}</td><td>${esc(row.user_name || "—")}</td>
        <td class="mono">${esc(row.src_ip || "—")}</td><td>${esc(row.computer || "—")}</td>
      </tr>`).join("") || '<tr><td colspan="6" class="empty">no events</td></tr>';
  } catch (err) {
    toast(err.message, true);
  }
}

$("#eventid-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const value = parseInt($("#eventid-input").value, 10);
  if (!Number.isFinite(value)) return;
  openEventId(value);
});
$("#eventid-body").addEventListener("click", (e) => {
  const eid = e.target.closest("[data-eid]");
  if (eid) { openEventId(parseInt(eid.dataset.eid, 10)); return; }
  const uid = e.target.closest("[data-uid]");
  if (uid) openEvent(uid.dataset.uid);
});
$("#eventid-chips").addEventListener("click", (e) => {
  const chip = e.target.closest("[data-eid]");
  if (chip) openEventId(parseInt(chip.dataset.eid, 10));
});
$("#eventid-hint").addEventListener("click", () => {
  $$("#tabs .tab").forEach((t) => t.classList.toggle("active", t.dataset.view === "overview"));
  $$(".view").forEach((v) => v.classList.remove("active"));
  $("#view-overview").classList.add("active");
});

/* --------------------------------------------------------------------- rules */
async function runRules() {
  const windowMinutes = parseInt($("#rules-window").value, 10) || 10;
  const list = $("#rules-list");
  list.innerHTML = '<p class="hint">running deterministic rules…</p>';
  try {
    const data = await api(`/api/rules?window=${windowMinutes}`);
    list.dataset.loaded = "1";
    $("#rules-summary").textContent =
      `${fmtNum(data.count)} finding(s) · ` +
      Object.entries(data.by_rule).map(([k, v]) => `${k}:${v}`).join(" · ");
    list.innerHTML = data.findings.length
      ? data.findings.map((f) => {
          const level = f.severity >= 4 ? "high" : f.severity >= 3 ? "" : "low";
          return `<div class="rule ${level}">
            <div class="rule-head">
              <strong>${esc(f.title)}</strong>
              <span class="rid">${esc(f.rule_id)} · severity ${f.severity}</span>
            </div>
            <p>${esc(f.explanation)}</p>
            <div class="meta">
              <span>${esc(fmtTs(f.first_seen))}</span>
              <span>→</span><span>${esc(fmtTs(f.last_seen))}</span>
              <span class="spacer"></span>
              ${f.evidence.slice(0, 6).map((uid) => `<button class="chip" data-uid="${esc(uid)}">${esc(uid.slice(0, 8))}</button>`).join("")}
            </div>
          </div>`;
        }).join("")
      : '<p class="hint">no rule hits in the current corpus</p>';
  } catch (err) {
    list.innerHTML = `<p class="note">${esc(err.message)}</p>`;
  }
}
$("#rules-run").addEventListener("click", runRules);

/* --------------------------------------------------------------------- files */
async function loadFiles() {
  try {
    const data = await api("/api/files");
    $("#files-table tbody").innerHTML = data.files.length
      ? data.files.map((f) => `<tr>
          <td>${esc(f.name)}</td>
          <td>${esc(f.channel || "—")}</td>
          <td class="num">${fmtNum(f.record_count)}</td>
          <td class="num">${fmtNum(f.stored_events)}</td>
          <td class="mono">${esc(String(f.sha256).slice(0, 20))}…</td>
          <td class="mono">${esc(fmtTs(f.imported_at))}</td>
        </tr>`).join("")
      : '<tr><td colspan="6" class="empty">nothing ingested yet</td></tr>';
  } catch (err) {
    toast(err.message, true);
  }
}

/* -------------------------------------------------------------------- drawer */
async function openEvent(uid) {
  try {
    const ev = await api(`/api/event/${encodeURIComponent(uid)}`);
    $("#drawer-title").textContent = `Event ${ev.event_id} · ${ev.action_label}`;
    $("#drawer-sub").textContent = `${fmtTs(ev.ts_utc)} · ${ev.uid}`;
    const fields = [
      ["Event ID", ev.event_id],
      ["Action", `${ev.action_label} (${ev.action})`],
      ["Category / outcome", `${ev.category} / ${ev.outcome}`],
      ["Severity", ev.severity],
      ["Timestamp", `${ev.ts_utc}  (${ev.ts_raw || "—"})`],
      ["Channel", ev.channel],
      ["Provider", ev.provider],
      ["Computer", ev.computer],
      ["User", [ev.user_domain, ev.user_name].filter(Boolean).join("\\")],
      ["User SID", ev.user_sid],
      ["Source IP", ev.src_ip],
      ["Source host", ev.src_host],
      ["Logon type", ev.logon_type ? `${ev.logon_type} · ${ev.logon_type_label || ""}` : ""],
      ["Logon ID", ev.logon_id],
      ["Process", ev.process_name],
      ["Parent process", ev.parent_process],
      ["Command line", ev.command_line],
      ["Target", ev.target],
      ["Status", [ev.status, ev.status_label].filter(Boolean).join(" · ")],
      ["Record #", ev.record_num],
      ["File", ev.file ? ev.file.name : ""],
    ];
    const dataFields = JSON.parse(ev.data_json || "{}");
    const dataRows = Object.entries(dataFields).slice(0, 60).map(([k, v]) =>
      `<dt>${esc(k)}</dt><dd>${esc(clip(v, 300))}</dd>`).join("");

    const neighborRows = ev.neighbors.map((n) => `
      <div class="item" data-uid="${esc(n.uid)}">
        <span class="mono">${fmtTs(n.ts_utc)}</span>
        <span><span class="mono">${n.event_id}</span> · ${esc(n.action_label)}</span>
        <span class="muted">${esc(n.user_name || n.src_ip || "")}</span>
      </div>`).join("");

    $("#drawer-body").innerHTML = `
      <div><h3>Normalized fields</h3>
        <dl class="kv">${fields.map(([k, v]) =>
          `<dt>${esc(k)}</dt><dd>${esc(v === null || v === undefined || v === "" ? "—" : v)}</dd>`).join("")}</dl>
      </div>
      <div><h3>Correlation</h3>
        <p class="hint">same user: ${fmtNum(ev.counts.same_user)} · same IP: ${fmtNum(ev.counts.same_ip)} ·
        same host: ${fmtNum(ev.counts.same_host)} · same logon session: ${fmtNum(ev.counts.same_logon)}</p>
      </div>
      <div><h3>Neighbors (±1h, same user or IP)</h3>
        <div class="list">${neighborRows || '<p class="hint">none</p>'}</div>
      </div>
      <div><h3>EventData</h3>
        <dl class="kv">${dataRows || "<dt>—</dt><dd></dd>"}</dl>
      </div>
      <div><h3>Raw XML</h3><pre class="xml">${esc(ev.raw_xml || "")}</pre></div>`;
    $("#drawer").classList.remove("hidden");
  } catch (err) {
    toast("could not load event: " + err.message, true);
  }
}

$("#drawer-close").addEventListener("click", () => $("#drawer").classList.add("hidden"));
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") $("#drawer").classList.add("hidden");
});
$("#drawer-body").addEventListener("click", (e) => {
  const item = e.target.closest("[data-uid]");
  if (item) openEvent(item.dataset.uid);
});

/* ------------------------------------------------------------------------ ai */
function renderAi(target, data) {
  const box = $(target);
  box.classList.remove("hidden");
  if (!data.available) {
    box.innerHTML = `<p class="note">Local AI unavailable: ${esc(data.reason || "unknown")}</p>`;
    return;
  }
  const findings = (data.key_findings || []).map((f) => `
    <div class="finding">
      <p>${esc(f.claim)}</p>
      <div class="uids">${f.evidence_uids.map((uid) =>
        `<button class="chip" data-uid="${esc(uid)}">${esc(uid.slice(0, 8))}</button>`).join("")}</div>
    </div>`).join("");
  const gaps = (data.gaps || []).length
    ? `<div><h3>Gaps</h3><ul>${data.gaps.map((g) => `<li>${esc(g)}</li>`).join("")}</ul></div>` : "";
  box.innerHTML = `
    <div><h3>Summary ${data.cached ? "· cached" : ""}</h3><p>${esc(data.summary)}</p></div>
    ${findings ? `<div><h3>Findings (verified against bundle)</h3>${findings}</div>` : ""}
    ${gaps}
    <p class="hint">model: ${esc(data.model || "local")} · confidence: ${esc(data.confidence)} ·
    advisory only — the deterministic results above are authoritative${
      data.dropped_claims ? ` · ${data.dropped_claims} uncited claim(s) dropped` : ""}</p>`;
}

async function askAi(question, eventId, target) {
  if (!question.trim()) return;
  const box = $(target);
  box.classList.remove("hidden");
  box.innerHTML = '<p class="hint">asking the local model…</p>';
  try {
    const data = await api("/api/ai/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question, event_id: eventId }),
    });
    renderAi(target, data);
  } catch (err) {
    box.innerHTML = `<p class="note">${esc(err.message)}</p>`;
  }
}

$("#ai-ask").addEventListener("click", () =>
  askAi($("#ai-question").value, null, "#ai-output"));
$("#eid-ai-ask").addEventListener("click", () =>
  askAi($("#eid-ai-question").value || "What stands out about these events?",
        state.eventId, "#eid-ai-output"));

$("#ai-output").addEventListener("click", (e) => {
  const chip = e.target.closest("[data-uid]");
  if (chip) openEvent(chip.dataset.uid);
});
$("#eid-ai-output").addEventListener("click", (e) => {
  const chip = e.target.closest("[data-uid]");
  if (chip) openEvent(chip.dataset.uid);
});

/* ---------------------------------------------------------------------- boot */
async function boot() {
  await Promise.all([loadHealth(), loadStats()]);
  await runSearch(true);
  loadFiles();
}

boot();
