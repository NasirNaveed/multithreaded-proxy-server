"use strict";

const $ = (id) => document.getElementById(id);
const token = document.querySelector('meta[name="mtp-token"]').content;
let paused = false;
let lastTable = "";
let lastList = "";

// Everything that comes from the network is put on the page as plain text
// (textContent), never as HTML, so a hostile site name cannot run code here.
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function setText(id, value) {
  $(id).textContent = value;
}

function fmtNum(n) {
  return Number(n).toLocaleString("en-US");
}

function fmtBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Number(n);
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return (i === 0 ? String(value) : value.toFixed(1)) + " " + units[i];
}

function fmtUptime(total) {
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h) return h + "h " + m + "m";
  if (m) return m + "m " + s + "s";
  return s + "s";
}

function statusClass(code) {
  return "s" + String(code).charAt(0);
}

function renderStatusBars(byStatus) {
  const box = $("status-list");
  box.replaceChildren();
  const codes = Object.keys(byStatus).sort();
  if (codes.length === 0) {
    box.appendChild(el("p", "No requests yet", "muted"));
    return;
  }
  const most = Math.max(...codes.map((c) => byStatus[c]));
  for (const code of codes) {
    const row = el("div", null, "bar-row " + statusClass(code));
    row.appendChild(el("span", code));
    const bar = el("span", null, "bar");
    const fill = el("i");
    fill.style.width = Math.max(4, Math.round((100 * byStatus[code]) / most)) + "%";
    bar.appendChild(fill);
    row.appendChild(bar);
    row.appendChild(el("span", fmtNum(byStatus[code]), "num"));
    box.appendChild(row);
  }
}

function renderTable(rows) {
  const key = JSON.stringify(rows);
  if (key === lastTable) return;
  lastTable = key;
  const body = $("req-body");
  body.replaceChildren();
  if (rows.length === 0) {
    const tr = el("tr");
    const td = el("td", "No requests yet. Point a browser at this proxy to see traffic.", "empty");
    td.colSpan = 7;
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  for (const row of rows.slice().reverse()) {
    const tr = el("tr");
    tr.appendChild(el("td", row.time));
    tr.appendChild(el("td", row.client));
    tr.appendChild(el("td", row.kind, "kind " + row.kind.toLowerCase()));
    const site = el("td", row.target, "site");
    site.title = row.target;
    tr.appendChild(site);
    const status = el("td");
    status.appendChild(el("span", row.status, "badge " + statusClass(row.status)));
    tr.appendChild(status);
    tr.appendChild(el("td", row.cache || "-", row.cache === "HIT" ? "hit" : "miss"));
    tr.appendChild(el("td", fmtBytes(row.down), "num"));
    body.appendChild(tr);
  }
}

function renderBlocklist(names) {
  const key = JSON.stringify(names);
  if (key === lastList) return;
  lastList = key;
  const list = $("block-list");
  list.replaceChildren();
  if (names.length === 0) {
    list.appendChild(el("li", "Nothing blocked yet", "none"));
    return;
  }
  for (const name of names) {
    const li = el("li");
    li.appendChild(el("span", name));
    const button = el("button", "Remove", "btn ghost small");
    button.type = "button";
    button.addEventListener("click", () => removeName(name));
    li.appendChild(button);
    list.appendChild(li);
  }
}

function render(data) {
  const s = data.stats;
  const c = data.cache;
  const cfg = data.config;
  setText("v-active", s.active);
  setText("s-active", "peak " + s.peak_active);
  setText("v-total", fmtNum(s.total_requests));
  setText("s-total", (s.by_kind.HTTP || 0) + " HTTP, " + (s.by_kind.HTTPS || 0) + " HTTPS");
  setText("v-down", fmtBytes(s.bytes_down));
  setText("v-up", fmtBytes(s.bytes_up));
  const lookups = c.hits + c.misses;
  setText("v-hits", fmtNum(c.hits));
  setText("s-hits", lookups ? Math.round((100 * c.hits) / lookups) + "% hit rate" : "no lookups yet");
  setText("v-entries", fmtNum(c.entries));
  setText("s-entries", fmtBytes(c.bytes) + (c.enabled ? " stored" : ", cache is off"));
  setText("v-blocked", fmtNum(s.by_status["403"] || 0));
  setText("v-rejected", fmtNum(s.rejected));
  setText("v-uptime", fmtUptime(s.uptime_seconds));
  setText("cache-line", c.hits + " hits, " + c.misses + " misses, " + c.stores + " stored");
  setText("config-line", "Proxy 127.0.0.1:" + cfg.proxy_port + "  |  up to " + cfg.max_clients +
    " clients  |  HTTPS ports " + cfg.connect_ports.join(", ") + "  |  " +
    (cfg.allow_private ? "private addresses ALLOWED" : "private addresses blocked"));
  renderStatusBars(s.by_status);
  renderTable(s.recent);
  renderBlocklist(data.blocklist);
}

function setState(kind, text) {
  $("state").className = "state " + kind;
  setText("state-text", text);
}

async function refresh() {
  try {
    const res = await fetch("/api/stats", { cache: "no-store" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    render(await res.json());
    setState(paused ? "" : "on", paused ? "Paused" : "Live");
  } catch (err) {
    setState("off", "Offline");
  }
}

async function post(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Token": token },
    body: JSON.stringify(body),
  });
  let data = {};
  try {
    data = await res.json();
  } catch (err) {
    data = {};
  }
  return { ok: res.ok, data: data };
}

function note(text, good) {
  const p = $("block-note");
  p.textContent = text;
  p.className = "note " + (good ? "good" : "bad");
}

async function removeName(name) {
  const result = await post("/api/blocklist/remove", { name: name });
  if (result.ok) {
    renderBlocklist(result.data.blocklist);
    note("Unblocked " + name, true);
  } else {
    note(result.data.error || "Could not remove it", false);
  }
}

$("block-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("block-name");
  const name = input.value.trim();
  if (!name) return;
  const result = await post("/api/blocklist/add", { name: name });
  if (result.ok) {
    input.value = "";
    renderBlocklist(result.data.blocklist);
    note("Blocked " + name + (result.data.saved ? "" : " (not saved to file)"), true);
  } else {
    note(result.data.error || "Could not add it", false);
  }
});

$("clear-cache").addEventListener("click", async () => {
  const result = await post("/api/cache/clear", {});
  if (result.ok) refresh();
});

$("pause").addEventListener("click", () => {
  paused = !paused;
  setText("pause", paused ? "Resume" : "Pause");
  setState(paused ? "" : "on", paused ? "Paused" : "Live");
  refresh();
});

refresh();
setInterval(() => {
  if (!paused) refresh();
}, 2000);