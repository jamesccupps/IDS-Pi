"use strict";
/* ids-console front end: hash-routed pages over the JSON API in app.py. No external dependencies. */

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const main = () => $("#main");
let FEAT = {};  // which optional parts this sensor has on (/api/me): unifi, explain, notify, tailscale, demo...
let timers = [];
let routeToken = 0;

async function api(path, opts) {
  const r = await fetch(path, Object.assign({ credentials: "same-origin" }, opts || {}));
  if (r.status === 401) { location.href = "/login"; throw new Error("login"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
const post = (path, body) => api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
/* A short message at the bottom of the screen. Buttons that save something (Acknowledge, It's normal, Mute, Keep)
   used to swallow a failure: the page redrew and nothing said the click hadn't counted. */
function toast(msg, bad) {
  let t = $("#toast");
  if (!t) { t = document.createElement("div"); t.id = "toast"; t.setAttribute("role", "status"); document.body.appendChild(t); }
  t.textContent = msg;
  t.className = "toast" + (bad ? " bad" : "");
  t.style.display = "block";
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { t.style.display = "none"; }, bad ? 7000 : 2500);
}
const why = e => /fetch|network|load failed/i.test(e.message) ? "the sensor didn't answer" : e.message;
const failed = what => e => { if (e.message !== "login") toast(`${what}: ${why(e)}. Nothing was changed.`, true); };

/* ---------- formatting */
function fmtB(b) {
  b = +b || 0;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return (i === 0 ? b.toFixed(0) : b < 10 ? b.toFixed(1) : b.toFixed(0)) + " " + u[i];
}
function fmtBps(b) {
  b = +b || 0;
  const u = ["b/s", "kb/s", "Mb/s", "Gb/s"];
  let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return (b < 10 && i ? b.toFixed(1) : b.toFixed(0)) + " " + u[i];
}
const fmtN = n => (+n || 0).toLocaleString();
function ago(ts) {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts;
  if (s < 0) return "in " + dur(-s);
  if (s < 45) return "just now";
  return dur(s) + " ago";
}
function dur(s) {
  s = Math.abs(s);
  if (s < 90) return Math.round(s) + " s";
  if (s < 5400) return Math.round(s / 60) + " min";
  if (s < 172800) return Math.round(s / 3600) + " h";
  return Math.round(s / 86400) + " days";
}
const tstr = ts => ts ? new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" }) : "";
const tshort = ts => ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : "";
const flag = cc => cc && /^[A-Z]{2}$/.test(cc) ? `<span class="cc ${!FEAT.home_country || cc === FEAT.home_country ? "" : "foreign"}" title="${cc}">${cc}</span>` : "";
const sevName = s => ({ 1: "high", 2: "medium", 3: "low" }[s] || "info");
const sevChip = s => `<span class="chip ${typeof s === "number" ? sevName(s) : esc(s)}">${typeof s === "number" ? ["", "High", "Medium", "Low", "Info"][s] || "Info" : esc(s)}</span>`;
const devLink = (mac, label) => mac ? `<a href="#/device/${encodeURIComponent(mac)}">${esc(label || mac)}</a>` : esc(label || "");
const who = (name, ip) => name ? `${esc(name)} <span class="faint mono">${esc(ip)}</span>` : `<span class="mono">${esc(ip)}</span>`;
function pcapLink(o, label = "Packets") {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== "") q.set(k, v);
  return `<a class="btn sm" href="/api/pcap?${q}" download title="Download these packets (open in Wireshark)">${label}</a>`;
}
const v4 = ips => { const a = ips.filter(i => !/^fe80:/i.test(i)); return a.length ? a : ips; };
const loading = () => `<div class="loading"><span class="spin"></span> Loading…</div>`;
function hashParams() {
  const i = location.hash.indexOf("?");
  return new URLSearchParams(i >= 0 ? location.hash.slice(i + 1) : "");
}
const pref = (k, d) => localStorage.getItem("ids." + k) ?? d;
const setPref = (k, v) => localStorage.setItem("ids." + k, v);
function every(ms, fn) { timers.push(setInterval(fn, ms)); }

/* ---------- small components */
function seg(name, options, current, onChange) {
  const id = "seg-" + name;
  setTimeout(() => $$(`#${id} button`).forEach(b => b.onclick = () => {
    $$(`#${id} button`).forEach(x => x.classList.toggle("on", x === b));
    onChange(b.dataset.v);
  }));
  return `<div class="seg" id="${id}">${options.map(([v, l]) => `<button data-v="${v}" class="${String(v) === String(current) ? "on" : ""}">${l}</button>`).join("")}</div>`;
}
function hoursSeg(current, onChange) {
  return seg("hours", [[1, "1 h"], [24, "24 h"], [168, "7 days"], [336, "14 days"]], current, onChange);
}
function bars(items, opts) {
  const max = Math.max(1, ...items.map(opts.total));
  if (!items.length) return `<div class="empty">Nothing yet</div>`;
  return `<div class="bars">${items.map(it => {
    const parts = opts.parts ? opts.parts(it) : [[opts.total(it), "var(--accent)"]];
    return `<div class="bar"><div class="n">${opts.label(it)}</div><div class="v">${opts.value(it)}</div>
      <div class="track">${parts.map(([v, col]) => `<i style="width:${(100 * v / max).toFixed(2)}%;background:${col}"></i>`).join("")}</div></div>`;
  }).join("")}</div>`;
}
/* Tables. A column with `s` (row -> a number or text) can be sorted by clicking its heading, in a table that has
   opts.id. The id also remembers the order, so a redraw (the Devices filter, a poll) keeps it. */
const SORTS = new Map();   // table id -> [column, 1 (A-Z, smallest first) or -1]
const cmpVals = (x, y) => typeof x === "number" && typeof y === "number" ? x - y
  : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: "base" });
function table(cols, rows, opts = {}) {
  if (!rows.length) return `<div class="empty">${opts.empty || "Nothing found"}</div>`;
  const st = opts.id ? SORTS.get(opts.id) : null;
  const key = c => r => { const v = c.s(r); return v === null || v === undefined ? "" : v; };
  if (st && cols[st[0]] && cols[st[0]].s) {
    const k = key(cols[st[0]]);
    rows = rows.map((r, i) => [k(r), i, r]).sort((a, b) => cmpVals(a[0], b[0]) * st[1] || a[1] - b[1]).map(x => x[2]);
  }
  const th = (c, i) => {
    const can = opts.id && c.s;
    return `<th class="${c.num ? "num" : ""}${can ? " sortable" + (st && st[0] === i ? (st[1] > 0 ? " asc" : " desc") : "") : ""}"${can ? ` data-col="${i}" title="Sort by this column"` : ""}>${c.h}</th>`;
  };
  const td = (c, r) => {
    let sort = "";
    if (opts.id && c.s) { const v = key(c)(r); sort = ` data-s="${esc(v)}"${typeof v === "number" ? " data-n" : ""}`; }
    return `<td class="${c.num ? "num" : ""} ${c.cls || ""}"${sort}>${c.f(r)}</td>`;
  };
  return `<div class="wrapx ${opts.scroll ? "scroll" : ""}"><table class="tbl"${opts.id ? ` data-sort="${esc(opts.id)}"` : ""}><thead><tr>${cols.map(th).join("")}</tr></thead>
    <tbody>${rows.map((r, i) => `<tr ${opts.rowAttr ? opts.rowAttr(r, i) : ""}>${cols.map(c => td(c, r)).join("")}</tr>`).join("")}</tbody></table></div>`;
}
document.addEventListener("click", ev => {  // sort by a column: the rows move, so whatever is attached to them stays
  const th = ev.target.closest("th.sortable");
  if (!th) return;
  const tbl = th.closest("table"), id = tbl.dataset.sort, col = +th.dataset.col, body = tbl.tBodies[0];
  $$("tr.detail", tbl).forEach(r => r.remove());
  const rows = [...body.rows].map((tr, i) => { const d = tr.cells[col].dataset; return ["n" in d ? +d.s : d.s, i, tr]; });
  const cur = SORTS.get(id);
  // first click: biggest or newest first for numbers, A-Z for text; the next click turns it round
  const dir = cur && cur[0] === col ? -cur[1] : rows.length && typeof rows[0][0] === "number" ? -1 : 1;
  SORTS.set(id, [col, dir]);
  rows.sort((a, b) => cmpVals(a[0], b[0]) * dir || a[1] - b[1]).forEach(r => body.appendChild(r[2]));
  $$("th", tbl).forEach(x => x.classList.remove("asc", "desc"));
  th.classList.add(dir > 0 ? "asc" : "desc");
});

/* ---------- charts (SVG) */
const tip = () => $("#tip");
function showTip(e, html) { const t = tip(); t.innerHTML = html; t.style.display = "block"; t.style.left = Math.min(e.clientX + 14, innerWidth - 240) + "px"; t.style.top = (e.clientY + 14) + "px"; }
function hideTip() { tip().style.display = "none"; }

function lineChart(el, pts, o = {}) {
  const W = el.clientWidth || 600, H = o.height || 180, pl = 56, pr = 8, pt = 8, pb = 22;
  if (!pts.length) { el.innerHTML = `<div class="empty">Waiting for data…</div>`; return; }
  const t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1;
  const vmax = Math.max(1, ...pts.map(p => p[1])) * 1.1;
  const x = t => pl + (W - pl - pr) * (t - t0) / Math.max(1, t1 - t0);
  const y = v => pt + (H - pt - pb) * (1 - v / vmax);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join("");
  const area = line + `L${x(t1).toFixed(1)},${y(0)}L${x(t0).toFixed(1)},${y(0)}Z`;
  const ticks = [0, .25, .5, .75, 1].map(f => vmax * f);
  const xt = W < 520 ? 3 : 5;
  const fmt = o.fmt || (v => v.toFixed(0));
  el.innerHTML = `<svg class="chart" viewBox="0 0 ${W} ${H}" height="${H}">
    <defs><linearGradient id="g${o.id || "a"}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="${o.color || "#4f9dff"}" stop-opacity=".35"/><stop offset="1" stop-color="${o.color || "#4f9dff"}" stop-opacity="0"/></linearGradient></defs>
    <g class="grid">${ticks.map(v => `<line x1="${pl}" x2="${W - pr}" y1="${y(v)}" y2="${y(v)}"/><text x="${pl - 6}" y="${y(v) + 4}" text-anchor="end">${fmt(v)}</text>`).join("")}</g>
    ${Array.from({ length: xt }, (_, i) => { const t = t0 + (t1 - t0) * i / (xt - 1); return `<text x="${x(t)}" y="${H - 5}" text-anchor="${i === 0 ? "start" : i === xt - 1 ? "end" : "middle"}">${tshort(t)}</text>`; }).join("")}
    <path d="${area}" fill="url(#g${o.id || "a"})"/><path d="${line}" fill="none" stroke="${o.color || "#4f9dff"}" stroke-width="1.6"/>
    <line class="cursor" y1="${pt}" y2="${H - pb}" stroke="#8b98a9" stroke-dasharray="3 3" style="display:none"/>
    <rect x="${pl}" y="${pt}" width="${W - pl - pr}" height="${H - pt - pb}" fill="transparent"/></svg>`;
  const svg = $("svg", el), cur = $(".cursor", el);
  $("rect", svg).onmousemove = e => {
    const r = svg.getBoundingClientRect(), tx = t0 + (t1 - t0) * ((e.clientX - r.left) * W / r.width - pl) / (W - pl - pr);
    let best = pts[0];
    for (const p of pts) if (Math.abs(p[0] - tx) < Math.abs(best[0] - tx)) best = p;
    cur.setAttribute("x1", x(best[0])); cur.setAttribute("x2", x(best[0])); cur.style.display = "";
    showTip(e, `<b>${fmt(best[1])}</b>${o.extra ? " · " + o.extra(best) : ""}<br><span class="dim">${tstr(best[0])}</span>`);
  };
  $("rect", svg).onmouseleave = () => { cur.style.display = "none"; hideTip(); };
}

function stackChart(el, rows, keys, o = {}) {
  const W = el.clientWidth || 600, H = o.height || 170, pl = 56, pr = 8, pt = 8, pb = 22;
  if (!rows.length) { el.innerHTML = `<div class="empty">Nothing yet</div>`; return; }
  const tot = r => keys.reduce((s, [k]) => s + (+r[k] || 0), 0);
  const vmax = Math.max(1, ...rows.map(tot)) * 1.08;
  const n = rows.length, step = (W - pl - pr) / Math.max(n, 12), bw = Math.min(34, Math.max(2, step * .72));
  const y = v => pt + (H - pt - pb) * (1 - v / vmax);
  const ticks = [0, .5, 1].map(f => vmax * f);
  const lbl = Math.max(1, Math.ceil(n / 8));
  el.innerHTML = `<svg class="chart" viewBox="0 0 ${W} ${H}" height="${H}">
    <g class="grid">${ticks.map(v => `<line x1="${pl}" x2="${W - pr}" y1="${y(v)}" y2="${y(v)}"/><text x="${pl - 6}" y="${y(v) + 4}" text-anchor="end">${fmtB(v)}</text>`).join("")}</g>
    ${rows.map((r, i) => {
      let acc = 0;
      const x = pl + step * i + (step - bw) / 2;
      return `<g data-i="${i}">${keys.map(([k, col]) => { const v = +r[k] || 0; const s = `<rect x="${x}" y="${y(acc + v)}" width="${bw}" height="${Math.max(0, y(acc) - y(acc + v))}" fill="${col}" rx="1.5"/>`; acc += v; return s; }).join("")}
        <rect x="${pl + step * i}" y="${pt}" width="${step}" height="${H - pt - pb}" fill="transparent"/>
        ${i % lbl === 0 ? `<text x="${x + bw / 2}" y="${H - 5}" text-anchor="middle">${o.label ? o.label(r) : tshort(r.hour)}</text>` : ""}</g>`;
    }).join("")}</svg>`;
  $$("g[data-i]", el).forEach(g => {
    const r = rows[+g.dataset.i];
    g.onmousemove = e => showTip(e, `<b>${o.label ? o.label(r) : tstr(r.hour)}</b><br>${keys.map(([k, col, name]) => `<i style="display:inline-block;width:9px;height:9px;background:${col};border-radius:2px"></i> ${name}: ${fmtB(r[k])}`).join("<br>")}`);
    g.onmouseleave = hideTip;
  });
}

/* ---------- pages */
const ICONS = {
  overview: '<path d="M3 13h8V3H3zm0 8h8v-6H3zm10 0h8V11h-8zm0-18v6h8V3z"/>',
  alerts: '<path d="M12 2 1 21h22L12 2zm1 15h-2v-2h2zm0-4h-2V9h2z"/>',
  findings: '<path d="M10 2a8 8 0 1 0 4.9 14.3l5.4 5.4 1.4-1.4-5.4-5.4A8 8 0 0 0 10 2zm0 2a6 6 0 1 1 0 12 6 6 0 0 1 0-12z"/>',
  devices: '<path d="M4 6h16v10H4zm-2 12h20v2H2zM6 8v6h12V8z"/>',
  search: '<path d="M3 5h18v2H3zm0 6h12v2H3zm0 6h18v2H3z"/>',
  live: '<path d="M2 12h4l3-8 4 16 3-8h6v2h-4.6L13 22 9 6l-1.6 6.7L2 14z"/>',
  reports: '<path d="M6 2h9l5 5v15H6zm8 1.5V8h4.5zM8 12h10v2H8zm0 4h10v2H8z"/>',
  capture: '<path d="M4 4h16v4H4zm0 6h16v4H4zm0 6h16v4H4zm2-11h2v2H6zm0 6h2v2H6zm0 6h2v2H6z"/>',
  status: '<path d="M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zm9.4 5.4-2-.3a7.5 7.5 0 0 1-.7 1.7l1.2 1.6-1.9 1.9-1.6-1.2c-.5.3-1.1.6-1.7.7l-.3 2h-2.8l-.3-2a7.5 7.5 0 0 1-1.7-.7l-1.6 1.2-1.9-1.9 1.2-1.6a7.5 7.5 0 0 1-.7-1.7l-2-.3v-2.8l2-.3c.1-.6.4-1.2.7-1.7L5 6.7l1.9-1.9 1.6 1.2c.5-.3 1.1-.6 1.7-.7l.3-2h2.8l.3 2c.6.1 1.2.4 1.7.7l1.6-1.2L19 6.7l-1.2 1.6c.3.5.6 1.1.7 1.7l2 .3z"/>',
};
ICONS.insights = '<path d="M12 2a7 7 0 0 0-4 12.7V17h8v-2.3A7 7 0 0 0 12 2zM9 19h6v2H9z"/>';
ICONS.settings = '<path d="M3 6h9v2H3zm13 0h5v2h-5zm-2-2h2v6h-2zM3 16h5v2H3zm9 0h9v2h-9zm-2-2h2v6h-2z"/>';
ICONS.evidence = '<path d="M3 3h18v5H3zm1 7h16v11H4zm5 2v2h6v-2z"/>';
ICONS.help = '<path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 16h-2v-2h2zm2.1-7.8-.9.9c-.8.8-1.2 1.4-1.2 2.9h-2v-.5c0-1.1.4-2.1 1.2-2.9l1.2-1.2a1.8 1.8 0 1 0-3-1.3H7.5a4 4 0 1 1 7.6 2.1z"/>';
const NAV = [["overview", "Overview"], ["alerts", "Alerts"], ["findings", "Findings"], ["devices", "Devices"], ["insights", "Insights"], ["search", "Search"], ["live", "Live"], ["reports", "Reports"], ["evidence", "Evidence"], ["capture", "Capture"], ["status", "Status"], ["settings", "Settings"], ["help", "Help"]];
const PAGE_NAMES = Object.assign(Object.fromEntries(NAV), { device: "Device" });

let settingsMsg = null;
async function pageSettings() {
  main().innerHTML = `<div class="head"><h1>Settings</h1><span class="sub">Explain with Claude</span></div><div id="out">${loading()}</div>`;
  const tok = routeToken;
  const s = await api("/api/settings");
  if (tok !== routeToken) return;
  const c = s.claude, msg = settingsMsg;
  settingsMsg = null;
  const note = m => m ? `<span style="color:${m.ok ? "#6fdc82" : "#ff8a82"}">${esc(m.message)}</span>` : "";
  const rulesCard = `<div class="card" style="margin-top:14px"><h2>Marked as normal <span class="r dim">never alert again · the dashboard still records them</span></h2>
      ${table([
        { h: "What", f: r => `<div>${esc(r.label || r.pattern)}</div><div class="faint mono" style="font-size:11.5px">${esc(r.pattern.replace(/\|\*\|/, " · any device · ").replace(/\|/g, " · "))}</div>` },
        { h: "Added", cls: "dim nowrap", f: r => `${esc(ago(r.created))}${r.user && r.user !== "you" ? "<div class=faint>" + esc(r.user) + "</div>" : ""}` },
        { h: "Kept off the phone", num: 1, f: r => r.hits ? `${fmtN(r.hits)}<div class="faint">${esc(ago(r.last_hit))}</div>` : `<span class="faint">0</span>` },
        { h: "", f: r => `<button class="btn sm ghost" data-unnormal="${r.id}">Remove</button>` },
      ], s.rules, { empty: "Nothing yet. Use “It's normal” on an alert, here or on your phone." })}
    </div>`;
  const localCard = c.local && c.local.enabled ? `<div class="card" style="margin-top:14px"><h2>${c.enabled ? "Without a key" : "Explain"}</h2><div class="dim">The local model <span class="mono">${esc(c.local.model)}</span> at <span class="mono">${esc(c.local.url)}</span> (Ollama; OLLAMA_URL in site.env). It answers from the item alone: it can't look anything up.</div></div>` : "";
  if (!c.enabled) {
    $("#out").innerHTML = `<div class="card"><h2>Explain with Claude is off</h2><div class="dim">With <b>CLAUDE=yes</b> in site.env (re-run the installer, or set <span class="mono">claude.enabled</span> in /etc/ids/site.json and restart the console) you can paste a Claude API key here, and every alert, finding and notice gets an <b>Explain</b> button: Claude looks up who owns each address, what your network did with it and what the web says about it, then gives a short verdict. It sends the item and what the sensor knows about the addresses in it to Anthropic under your key.</div></div>` + localCard + rulesCard;
    return;
  }
  $("#out").innerHTML = `
    <div class="card"><h2>Claude API key</h2>
      <div class="dim" style="margin-bottom:12px">With a key, <b>Explain</b> has Claude investigate: who owns each address, what your network actually did with it, what the web says about it, and then a short verdict.${c.local && c.local.enabled ? " Without one, Explain uses the local model below, which can't look anything up." : ""}</div>
      <div style="margin-bottom:10px">${c.configured ? `<span class="chip ok">key saved</span> ending <span class="mono">${esc(c.key_hint)}</span> · ${esc(ago(c.set_at))}${c.set_by && c.set_by !== "you" ? " by " + esc(c.set_by) : ""}` : `<span class="chip">no key yet</span>`}</div>
      <form id="keyform" autocomplete="off" class="frow">
        <input class="in" id="apikey" type="password" autocomplete="off" spellcheck="false" placeholder="${c.configured ? "Paste a new key to replace it" : "sk-ant-…"}">
        <button class="btn primary" type="submit">Save key</button>
        ${c.configured ? `<button class="btn" type="button" id="testkey">Test it</button><button class="btn ghost" type="button" id="rmkey">Remove</button>` : ""}
      </form>
      <div id="keymsg" style="margin-top:8px">${note(msg)}</div>
      <div class="faint" style="margin-top:10px">Make a key in the Claude Console: <a href="https://platform.claude.com/settings/keys" target="_blank" rel="noopener noreferrer">platform.claude.com → API keys</a>. It's kept on the sensor, readable only by the console, and never shown again. Explain sends the item and what the sensor knows about the addresses in it (device names, connections, lookups) to Anthropic under your key.</div>
    </div>
    <div class="card" style="margin-top:14px"><h2>Options</h2>
      <div class="formgrid">
        <label for="model">Model</label><select class="in" id="model">${c.models.map(m => `<option value="${esc(m.id)}"${m.id === c.model ? " selected" : ""}>${esc(m.label)} · $${m.in} in / $${m.out} out per million tokens</option>`).join("")}</select>
        <label for="effort">Effort</label><select class="in" id="effort">${["low", "medium", "high"].map(e => `<option${e === c.effort ? " selected" : ""}>${e}</option>`).join("")}</select>
        <label for="web">Web lookups</label><label class="chk"><input type="checkbox" id="web"${c.web ? " checked" : ""}> Claude may search the web and read pages it finds (about 1¢ a search)</label>
        <label for="limit">Daily limit</label><span><input class="in" id="limit" type="number" min="1" max="1000" value="${c.daily_limit}" style="width:90px"> explanations a day</span>
        <label for="triage">Phone alerts</label><label class="chk"><input type="checkbox" id="triage"${c.triage ? " checked" : ""}> Claude looks at each alert before it's sent, and the alert starts with its verdict (adds a minute or two)</label>
        <label for="harmless">"Harmless" verdicts</label><select class="in" id="harmless">${[["quiet", "send quietly (no sound or pop-up)"], ["hide", "don't send: dashboard only"], ["send", "send as usual"]].map(([v, t]) => `<option value="${v}"${v === c.harmless ? " selected" : ""}>${t}</option>`).join("")}</select>
      </div>
      <div style="margin-top:12px"><button class="btn" id="saveopts">Save options</button> <span id="optmsg"></span></div>
      <div class="faint" style="margin-top:10px">Last 30 days: ${s.usage.n} explanation${s.usage.n === 1 ? "" : "s"} with Claude${s.usage.n ? `, about $${s.usage.cost.toFixed(2)} in all (each answer shows its own cost)` : ""}.</div>
    </div>
    ${rulesCard}${localCard}`;
  $("#keyform").onsubmit = async ev => {
    ev.preventDefault();
    const k = $("#apikey").value.trim();
    if (!k) return;
    $("#keymsg").innerHTML = `<span class="dim">Saving and testing…</span>`;
    try {
      await post("/api/settings", { api_key: k });
      $("#apikey").value = "";
      settingsMsg = await post("/api/settings/test", {});
    } catch (e) { settingsMsg = { ok: false, message: e.message }; }
    route();
  };
  const tb = $("#testkey");
  if (tb) tb.onclick = async () => { $("#keymsg").innerHTML = `<span class="dim">Testing…</span>`; $("#keymsg").innerHTML = note(await post("/api/settings/test", {}).catch(e => ({ ok: false, message: e.message }))); };
  const rb = $("#rmkey");
  if (rb) rb.onclick = async () => { if (!confirm("Remove the saved Claude API key from the sensor?")) return; await post("/api/settings", { remove_key: true }); settingsMsg = { ok: true, message: "Key removed." }; route(); };
  $("#saveopts").onclick = async () => {
    try {
      await post("/api/settings", { model: $("#model").value, effort: $("#effort").value, web: $("#web").checked, daily_limit: +$("#limit").value,
        triage: $("#triage").checked, harmless: $("#harmless").value });
      $("#optmsg").innerHTML = note({ ok: true, message: "Saved." });
    } catch (e) { $("#optmsg").innerHTML = note({ ok: false, message: e.message }); }
  };
}

async function pageInsights() {
  const hours = +pref("hours", 24);
  main().innerHTML = `<div class="head"><h1>Insights</h1><span class="sub">DNS, services, software and what's still open</span>
    <div class="tools">${hoursSeg(hours, v => { setPref("hours", v); route(); })}</div></div><div id="out">${loading()}</div>`;
  const tok = routeToken;
  const r = await api("/api/insights?hours=" + hours);
  if (tok !== routeToken) return;
  const dev = x => x.orig_mac ? devLink(x.orig_mac, x.name || x.orig_h) : esc(x.name || x.orig_h);
  $("#out").innerHTML = `${r.as_of && Date.now() / 1000 - r.as_of > 90 ? `<div class="faint" style="margin:-8px 2px 10px">Worked out ${esc(ago(r.as_of))}; newer numbers are being prepared.</div>` : ""}
    <div class="card"><h2>Still running <span class="r dim">open 10+ minutes; counted in the totals already</span></h2>${longTable(r.long_running, false)}</div>
    ${FEAT.unifi ? `<div class="card" style="margin-top:14px"><h2>Blocked by UniFi <span class="r dim">the gateway's intrusion prevention and firewall policies</span></h2>${udmTable(r.udm_events)}</div>` : ""}
    <div class="grid g2" style="margin-top:14px">
      <div class="card"><h2>Most looked-up names</h2>${table([{ h: "Name", cls: "mono", f: x => `<div class="trunc" title="${esc(x.query)}"><a href="#/search?t=dns&q=${encodeURIComponent(x.query)}&hours=${hours}">${esc(x.query)}</a></div>` }, { h: "Lookups", num: 1, f: x => fmtN(x.n) }, { h: "Devices", num: 1, f: x => x.devs }], r.top_queries, { scroll: true })}</div>
      <div class="card"><h2>Names that don't exist <span class="r dim">bursts can mean malware guessing domains</span></h2>${table([{ h: "Name", cls: "mono", f: x => `<div class="trunc" title="${esc(x.query)}">${esc(x.query)}</div>` }, { h: "Lookups", num: 1, f: x => fmtN(x.n) }, { h: "Devices", num: 1, f: x => x.devs }], r.top_nx, { scroll: true, empty: "None" })}</div>
    </div>
    <div class="grid g2" style="margin-top:14px">
      <div class="card"><h2>DNS servers outside your network <span class="r dim">bypassing your router's DNS</span></h2>${table([{ h: "Device", f: dev }, { h: "Server", cls: "mono", f: x => `<span class="flag">${flag(x.cc)}</span> ${esc(x.resp_h)}:${x.resp_p}${x.resp_p === 853 ? ' <span class="chip">encrypted</span>' : ""}` }, { h: "Conns", num: 1, f: x => fmtN(x.n) }], r.resolvers, { empty: "None: everything uses your own DNS" })}</div>
      <div class="card"><h2>Encrypted DNS (DoH) <span class="r dim">lookups your router and this sensor can't see</span></h2>${table([{ h: "Device", f: dev }, { h: "Provider", cls: "mono", f: x => esc(x.host) }, { h: "Conns", num: 1, f: x => fmtN(x.n) }], r.doh, { empty: "None seen" })}</div>
    </div>
    <div class="card" style="margin-top:14px"><h2>Remote control, tunnels and drop services <span class="r dim">what each device has used; a first use is a finding</span></h2>${table([
      { h: "Device", s: x => (x.dev_name || "").toLowerCase(), f: x => x.mac ? devLink(x.mac, x.dev_name) : esc(x.dev_name || "") },
      { h: "Service", s: x => (x.name || "").toLowerCase(), f: x => `${esc(x.name)} <span class="faint mono">${esc(x.host || "")}</span>` },
      { h: "What", cls: "dim", s: x => x.what || "", f: x => esc(x.what || "") },
      { h: "First seen", s: x => +x.first || 0, f: x => esc(ago(x.first)) }, { h: "Last seen", s: x => +x.last || 0, f: x => esc(ago(x.last)) },
      { h: "Conns", num: 1, s: x => +x.n || 0, f: x => fmtN(x.n) }], r.watched || [], { scroll: true, id: "ins-watched", empty: "None seen yet" })}</div>
    <div class="card" style="margin-top:14px"><h2>Services on your network <span class="r dim">what devices offer each other</span></h2>${table([
      { h: "Device", s: x => (x.name || x.resp_h || "").toLowerCase(), f: x => who(x.name, x.resp_h) }, { h: "Port", cls: "mono", s: x => +x.resp_p || 0, f: x => `${x.resp_p}/${esc(x.proto)}` },
      { h: "Service", cls: "dim", s: x => x.service || "", f: x => esc(x.service || "") }, { h: "Clients", num: 1, s: x => +x.clients || 0, f: x => x.clients }, { h: "Conns", num: 1, s: x => +x.n || 0, f: x => fmtN(x.n) }], r.services, { scroll: true, id: "ins-services" })}</div>
    <div class="grid g2" style="margin-top:14px">
      <div class="card"><h2>Software seen <span class="r dim">from unencrypted traffic</span></h2>${table([{ h: "Device", f: x => who(x.host_name, x.host) }, { h: "Software", f: x => `${esc(x.name)} <span class="dim">${esc(x.version || "")}</span>` }, { h: "Type", cls: "dim", f: x => esc((x.stype || "").replace("::", " ")) }], r.software, { scroll: true, empty: "None yet" })}</div>
      <div class="card"><h2>Certificate problems</h2>${table([{ h: "Device", f: x => who(x.name, x.src) }, { h: "Problem", f: x => esc((x.msg || "").replace("SSL certificate validation failed with ", "")) }, { h: "Times", num: 1, f: x => fmtN(x.n) }], r.certs, { scroll: true, empty: "None" })}</div>
    </div>`;
}

function renderNav(active) {
  $("#nav").innerHTML = `<div class="brand"><span class="dot" id="hdot"></span> ${esc(FEAT.sensor || "ids-pi")}${FEAT.demo ? ' <span class="chip">demo</span>' : ""}</div>` +
    NAV.map(([k, l]) => `<a href="#/${k}" class="${k === active ? "on" : ""}"><svg viewBox="0 0 24 24" fill="currentColor">${ICONS[k]}</svg>${l}<span class="badge-slot" data-k="${k}"></span></a>`).join("") +
    `<div class="foot" id="navfoot"></div>`;
}

async function pageOverview() {
  const hours = +pref("hours", 24);
  main().innerHTML = `<div class="head"><h1>Overview</h1><span class="sub">Everything crossing the mirrored link</span>
    <div class="tools">${hoursSeg(hours, v => { setPref("hours", v); route(); })}</div></div>
    <div id="firstrun"></div>
    <div class="health${pref("tiles", "") === "1" ? " open" : ""}" id="health">${loading()}</div>
    <div class="grid g3 ovtop" style="margin-top:14px">
      <div class="span2 ovleft">
        <div class="card"><h2>Live traffic on the mirror <span class="r dim" id="livenow"></span></h2><div id="live"></div></div>
        <div class="grid g4" id="stats"></div>
        <div class="card"><h2>Internet traffic by hour <span class="r legend"><span><i style="background:var(--down)"></i>Download</span><span><i style="background:var(--up)"></i>Upload</span><span><i style="background:var(--local)"></i>Between your networks</span></span></h2><div id="hourly"></div></div>
      </div>
      <div class="card attcard"><h2>Needs attention</h2><div id="blocks"></div><div id="att">${loading()}</div></div>
    </div>
    <div class="grid g3" style="margin-top:14px">
      <div class="card"><h2>Busiest devices <span class="r"><a href="#/devices">All devices</a></span></h2><div id="topdev"></div></div>
      <div class="card"><h2>Apps and services</h2><div id="apps"></div></div>
      <div class="card"><h2>Top destinations</h2><div id="topdst"></div></div>
    </div>
    <div class="grid g3" style="margin-top:14px">
      <div class="card span2"><h2>Still running <span class="r dim">connections open 10+ minutes</span></h2><div id="longrun"></div></div>
      <div class="card"><h2>Countries</h2><div id="ctry"></div></div>
    </div>
    ${FEAT.unifi ? `<div class="card" style="margin-top:14px"><h2>Blocked by UniFi <span class="r dim" id="udmsum"></span></h2><div id="udm"></div></div>` : ""}`;
  const tok = routeToken;
  const live = async () => {
    const r = await api("/api/rates?window=3600");
    if (tok !== routeToken) return;
    lineChart($("#live"), r.points.map(p => [p[0], p[1]]), { fmt: fmtBps, id: "live", extra: p => "" });
    const last = r.points[r.points.length - 1];
    if (last) $("#livenow").textContent = fmtBps(last[1]) + " · " + fmtN(last[2]) + " packets/s";
  };
  live(); every(5000, live);
  const o = await api("/api/overview?hours=" + hours);
  if (tok !== routeToken) return;
  $("#health").innerHTML = healthBlock(Object.assign({}, o.health, { model: o.model, notify: o.notify }));
  $("#firstrun").innerHTML = firstRun(o);
  $("#stats").innerHTML = statCards(o);
  $("#att").innerHTML = attentionList(o.attention, o.attention_acked);
  paintBlocks();
  stackChart($("#hourly"), o.hourly, [["down", "var(--down)", "Download"], ["up", "var(--up)", "Upload"], ["local", "var(--local)", "Between networks"]]);
  $("#topdev").innerHTML = bars(o.top_devices, {
    total: d => d.up + d.down, label: d => devLink(d.mac, d.name || d.ip) + ` <span class="faint">${esc(d.net || "")}</span>`,
    value: d => `↓${fmtB(d.down)} ↑${fmtB(d.up)}`, parts: d => [[d.down, "var(--down)"], [d.up, "var(--up)"]],
  });
  $("#topdst").innerHTML = bars(o.top_dests, {
    total: d => d.b, label: d => `<span class="flag">${flag(d.cc)}</span> <a href="#/search?q=${encodeURIComponent(d.dest)}">${esc(d.dest)}</a>`,
    value: d => `${fmtB(d.b)} · ${d.devs} dev`,
  });
  $("#apps").innerHTML = appBars(o.apps);
  $("#longrun").innerHTML = longTable(o.long_running, true);
  if (FEAT.unifi) {
    $("#udmsum").textContent = `${o.udm.threats} intrusion attempt${o.udm.threats === 1 ? "" : "s"} · ${o.udm.firewall} firewall block${o.udm.firewall === 1 ? "" : "s"}${o.udm.checked ? ` · the sensor's capture shows ${o.udm.confirmed} of ${o.udm.checked} checked` : ""}`;
    $("#udm").innerHTML = udmTable(o.udm.latest);
  }
  $("#ctry").innerHTML = bars(o.countries, { total: d => d.b, label: d => `<span class="flag">${flag(d.cc)}</span> ${esc(d.cc)}`, value: d => fmtB(d.b) + " · " + fmtN(d.n) });
}

function statCards(o) {
  const ac = o.alert_counts || {};
  return [
    ["Downloaded", fmtB(o.internet.down), "from the internet"],
    ["Uploaded", fmtB(o.internet.up), "to the internet"],
    ["Connections", fmtN(o.internet.n), fmtN(o.dns_count) + " DNS lookups"],
    ["Alerts", fmtN((ac[1] || 0) + (ac[2] || 0) + (ac[3] || 0)), `${ac[1] || 0} high · ${ac[2] || 0} medium · ${ac[3] || 0} low · ${fmtN(ac[4] || 0)} info`],
  ].map(([l, v, s]) => `<div class="card stat"><span class="l">${l}</span><span class="v">${v}</span><span class="s">${s}</span></div>`).join("");
}

/* ---------- the first hours: what has to happen before there's anything to see, with the fix for each step */
function firstRun(o) {
  const h = o.health || {}, s = h.services || {}, an = h.analyzer || {}, m = o.model || {};
  const conns = (o.internet || {}).n || 0, since = an.since ? Date.now() / 1000 - an.since : 0;
  if (conns > 0 && since > 3 * 86400) return "";  // settled in: nothing to show
  const steps = [
    [!!(h.link || {}).carrier, "The capture port has a link", "Plug the Pi's Ethernet into the switch port that gets the mirror."],
    [s.suricata === "active" && s.zeek === "active", "Suricata and Zeek are running", "On the Pi: sudo ids-pi doctor"],
    [(o.dns_count || 0) > 0 || conns > 0, "Traffic arrives from the mirror", "If the live graph stays flat, mirroring isn't on yet: copy the router's uplink port (both directions) to the Pi's port. See Help."],
    [!!an.last, "The first behaviour analysis has run", "It runs every hour, a few minutes past the hour."],
    [since > 86400, "New-device alerts are on", "They start after 24 hours, so the devices already on your network don't each raise one."],
    [(m.ready || 0) > 0, "The learning model knows your devices", `Each device needs about ${m.need || 36} active hours before it's judged against its own normal.`],
  ];
  const done = steps.filter(x => x[0]).length;
  return `<div class="card" style="margin-bottom:14px"><h2>Getting started <span class="r dim">${done} of ${steps.length} done · this card goes away on its own</span></h2>
    <ol class="checklist">${steps.map(([ok, t, fix]) => `<li class="${ok ? "ok" : ""}"><b>${ok ? "✓" : "○"} ${esc(t)}</b>${ok ? "" : `<div class="dim">${esc(fix)}</div>`}</li>`).join("")}</ol>
    <div class="faint">Questions? The <a href="#/help">Help</a> page explains each part of the console.</div></div>`;
}

/* The parts of the sensor: [state, name, what it says, where a click goes]. healthTiles = the grid (Status);
   healthBlock = Overview's version, which on a phone folds to one line unless something is wrong (a dozen tiles
   pushed "Needs attention" two screens down). */
function healthList(h) {
  const s = h.services || {}, su = h.suricata || {};
  const st = v => v === "active" ? "" : v === "inactive" || v === "unknown" ? "off" : "bad";
  const drops = su.kernel_packets ? 100 * (su.kernel_drops || 0) / (su.kernel_packets + (su.kernel_drops || 0)) : 0;
  const pc = h.pcap || {};
  const keep = pc.oldest ? Date.now() / 1000 - pc.oldest : 0;
  const an = h.analyzer || {};
  const learning = an.since && Date.now() / 1000 - an.since < 72 * 3600;
  const m = h.model || {}, nt = h.notify || {};
  const ssd = h.ssd || {}, ssdBad = !!(ssd.warning & 0x1d) || ssd.spare <= ssd.spare_min || ssd.used >= 100;
  const tiles = [
    [h.link?.carrier ? "" : "bad", "Capture port", h.link?.carrier ? `Linked at ${h.link.speed} Mb/s` : "No link: check the cable to the switch's mirror port"],
    [st(s.suricata) || (drops > 1 ? "warn" : ""), "Suricata", s.suricata === "active" ? `${fmtN(su.rules || 0)} rules · ${drops.toFixed(drops < 1 ? 2 : 1)}% dropped` : s.suricata],
    [st(s.zeek) || ((h.zeek_loss || 0) > 1 ? "warn" : ""), "Zeek", s.zeek === "active" ? `${(h.zeek_loss ?? 0).toFixed(2)}% capture loss${h.zeek_workers > 1 ? ` · ${h.zeek_workers} workers` : ""}` : s.zeek],
    [st(s["pcap-ring"]), "Packet capture", s["pcap-ring"] === "active" ? `every packet: last ${dur(keep)}${pc.starts_oldest ? ` · connection starts: ${dur(Date.now() / 1000 - pc.starts_oldest)}` : ""}` : s["pcap-ring"], "#/capture"],
    [h.intel?.indicators ? (Date.now() / 1000 - h.intel.updated > 86400 ? "warn" : "") : "warn", "Threat intel", h.intel?.indicators ? `${fmtN(h.intel.indicators)} indicators · ${ago(h.intel.updated)}` : "not loaded"],
    [an.last || learning ? "" : "warn", "Behaviour analysis", an.last ? `last run ${ago(an.last)}${learning ? " · learning" : ""}` : "first run within the hour", "#/findings"],
    ["", "Learning model", m.devices ? (m.ready ? `${m.ready} of ${m.devices} devices learned${m.flagged_24h ? ` · ${m.flagged_24h} unusual hour${m.flagged_24h === 1 ? "" : "s"} today` : ""}` : `learning ${m.devices} devices (needs ${m.need} active hours each)`) : "starts with the first full hour", "#/devices"],
    [FEAT.notify && nt.configured ? (nt.error ? "warn" : "") : "off", "Phone alerts", !FEAT.notify ? "off (NOTIFY=no)" : nt.configured ? (nt.error ? `last send failed: ${nt.error}` : `on · ${nt.sent_24h || 0} sent today`) : "off: run sudo ids-notify-setup"],
    ...(FEAT.unifi ? [[(h.unifi || {}).configured ? ((h.unifi || {}).error ? "warn" : "") : "off", "UniFi sync", (h.unifi || {}).configured ? ((h.unifi || {}).error ? `failed: ${h.unifi.error}` : `names + blocks · ${ago(h.unifi.last_run)}`) : "waiting for a view-only key"]] : []),
    [(h.backup || {}).last && Date.now() / 1000 - h.backup.last < 36 * 3600 ? "" : "warn", "Backup", (h.backup || {}).last ? `to the backup drive · ${ago(h.backup.last)} (${h.backup.size || "?"})` : "none yet"],
    [h.disk && h.disk.free / h.disk.total < .1 || ssdBad ? "bad" : ssd.used >= 90 ? "warn" : "", "Disk", (h.disk ? `${fmtB(h.disk.free)} free of ${fmtB(h.disk.total)}` : "") + (ssd.ts ? ` · SSD ${ssdBad ? "reports a problem" : `${ssd.used}% worn`}` : "")],
    [(h.temp || 0) > 75 ? "warn" : "", "Sensor", `${h.temp ? h.temp.toFixed(0) + " °C · " : ""}${h.mem ? fmtB(h.mem.avail) + " RAM free" : ""}`],
  ];
  const bad = tiles.some(t => t[0] === "bad");
  const dot = $("#hdot");
  if (dot) dot.classList.toggle("bad", bad);
  return tiles;
}
const tileHTML = (tiles, links) => tiles.map(([c, t, d, href]) => {
  const to = links ? href || "#/status" : "";
  const cls = `tile${c === "bad" || c === "warn" ? " prob" : ""}`, inner = `<span class="ind ${c}"></span><div><div class="t">${t}</div><div class="d">${esc(d)}</div></div>`;
  return to ? `<a class="${cls}" href="${to}">${inner}</a>` : `<div class="${cls}">${inner}</div>`;
}).join("");
const healthTiles = h => tileHTML(healthList(h), false);
function healthBlock(h) {
  const tiles = healthList(h);
  const bad = tiles.filter(t => t[0] === "bad").length, prob = bad + tiles.filter(t => t[0] === "warn").length;
  const open = pref("tiles", "") === "1";
  return `<button class="hsum" id="hsum" aria-expanded="${open}"><span class="ind ${bad ? "bad" : prob ? "warn" : ""}"></span>
      <span>${prob ? `Sensor: ${prob} thing${prob === 1 ? "" : "s"} to check` : "Sensor: everything is working"}</span><span class="faint more">${open ? "Hide" : `All ${tiles.length}`}</span></button>
    <div class="tiles${prob ? "" : " allok"}" id="tiles">${tileHTML(tiles, true)}</div>`;
}
document.addEventListener("click", ev => {  // the phone's one-line summary opens and closes the tiles
  const b = ev.target.closest("#hsum");
  if (!b) return;
  const open = $("#health").classList.toggle("open");
  setPref("tiles", open ? "1" : "");
  b.setAttribute("aria-expanded", open);
  $(".more", b).textContent = open ? "Hide" : `All ${$$("#tiles .tile").length}`;
});

const KIND_COLOR = { video: "#f0883e", music: "#3fb950", games: "#a371f7", social: "#db61a2", chat: "#7cc4ff",
  calls: "#7cc4ff", updates: "#d29922", cloud: "#4f9dff", platform: "#8b98a9", "smart home": "#56d4bc",
  devices: "#56d4bc", network: "#6e7cff", cdn: "#5c6878", work: "#4f9dff" };
function appBars(apps) {
  return bars(apps || [], {
    total: a => a.b, label: a => `${esc(a.app)} <span class="faint">${esc(a.kind || "")}</span>`,
    value: a => `${fmtB(a.b)} · ${a.devs} dev`, parts: a => [[a.b, KIND_COLOR[a.kind] || "var(--faint)"]],
  });
}
const VERDICT = { confirmed: ["ok", "confirmed"], data: ["medium", "data flowed first"], unseen: ["", "not on the LAN side"],
  before: ["", "before the capture"], unknown: ["", "no addresses"] };
function udmTable(rows) {
  return table([
    { h: "When", cls: "nowrap dim", f: e => tstr(e.ts) },
    { h: "What", f: e => e.event === "THREAT_BLOCKED" ? `<span class="chip high">intrusion attempt</span>` : `<span class="chip">firewall</span>${e.policy ? ` <span class="dim">${esc(e.policy)}</span>` : ""}` },
    { h: "From", f: e => who(e.src_label, e.src || "") },
    { h: "To", f: e => who(e.dst_label, e.dst || "") + (e.verify && e.verify.name ? `<div class="faint mono">${flag(e.verify.cc)} ${esc(e.verify.name)}</div>` : "") },
    { h: "The sensor's capture", f: e => {
      const v = e.verify;
      if (!v) return `<span class="faint">—</span>`;
      const [cls, label] = VERDICT[v.verdict] || ["", v.verdict];
      return `<span class="chip ${cls}" title="${esc(v.summary)}">${label}</span>
        ${v.alerts && v.alerts.length ? `<span class="chip medium" title="${esc(v.alerts.map(a => a.signature).join("; "))}">Suricata: ${v.alerts.length}</span>` : ""}
        <div class="dim" style="font-size:12.5px;margin-top:3px;max-width:420px">${esc(v.summary)}</div>
        ${v.n ? pcapLink(v.pcap, "Packets") : ""}`;
    } },
  ], rows || [], { empty: "Nothing blocked in this time range", scroll: true });
}

function longTable(rows, compact) {
  return table([
    { h: "Device", f: r => r.orig_mac ? devLink(r.orig_mac, r.orig_name || r.orig_h) : esc(r.orig_h) },
    { h: "To", f: r => `<span class="flag">${flag(r.cc)}</span> ${r.host ? esc(r.host) : who(r.resp_name, r.resp_h)}<span class="faint mono">:${r.resp_p}</span>${r.app && r.app !== "Other" ? ` <span class="chip">${esc(r.app)}</span>` : ""}` },
    { h: "Open for", num: 1, f: r => dur(r.duration || 0) },
    { h: "Sent", num: 1, f: r => fmtB(r.orig_bytes) },
    { h: "Received", num: 1, f: r => fmtB(r.resp_bytes) },
    ...(compact ? [] : [{ h: "", f: r => pcapLink({ ts: r.ts, dur: r.duration || 0, a: r.orig_h, b: r.resp_h, ap: r.orig_p, bp: r.resp_p }) }]),
  ], (rows || []).slice(0, compact ? 8 : 60), { empty: "Nothing open longer than 10 minutes right now" });
}

function ackButtons(key, acked, snoozedUntil, normal, anyDevice, label) {
  if (!key) return "";
  if (normal) return `<span class="acts"><span class="chip ok">marked normal</span>
    <button class="btn sm ghost" data-unnormal="${normal}" title="Remove the rule: it alerts again">Undo</button></span>`;
  if (acked) return `<span class="acts"><span class="dim">${snoozedUntil ? "snoozed until " + tshort(snoozedUntil) : "acknowledged"}</span>
    <button class="btn sm ghost" data-ack="${esc(key)}" data-undo="1">Undo</button></span>`;
  return `<span class="acts"><button class="btn sm" data-ack="${esc(key)}" title="Hide it until it happens again">Acknowledge</button>
    <button class="btn sm ghost" data-ack="${esc(key)}" data-snooze="1" title="Hide it for an hour, even if it repeats">Snooze 1 h</button>
    <button class="btn sm ghost" data-ack="${esc(key)}" data-snooze="24" title="Hide it for a day, even if it repeats">1 day</button>
    <button class="btn sm ghost" data-normal="${esc(key)}" data-any="${anyDevice ? 1 : ""}" data-label="${esc((label || "").slice(0, 200))}" title="${key.startsWith("anomaly|") ? "This much is normal for this device: up to twice as much won't alert again, more still will (a rule you can remove in Settings)" : "Never alert about this again (a rule you can remove in Settings)"}">It's normal</button></span>`;
}
document.addEventListener("click", async ev => {  // "It's normal": this device only, or any device
  const b = ev.target.closest("button[data-normal], button[data-normal-scope], button[data-unnormal], button[data-normal-cancel]");
  if (!b) return;
  ev.stopPropagation();
  if (b.dataset.normalCancel) return route();
  if (b.dataset.unnormal) { b.disabled = true; await post("/api/normal", { id: +b.dataset.unnormal, remove: true }).catch(failed("Couldn't remove the rule")); return route(); }
  if (b.dataset.normal && b.dataset.any) {  // ask how wide
    const acts = b.closest(".acts");
    acts.innerHTML = `<span class="dim">Normal for</span>
      <button class="btn sm" data-normal-scope="exact" data-key="${esc(b.dataset.normal)}" data-label="${esc(b.dataset.label)}">this device</button>
      <button class="btn sm" data-normal-scope="any_device" data-key="${esc(b.dataset.normal)}" data-label="${esc(b.dataset.label)}">any device</button>
      <button class="btn sm ghost" data-normal-cancel="1">Cancel</button>`;
    return;
  }
  b.disabled = true;
  await post("/api/normal", { key: b.dataset.key || b.dataset.normal, scope: b.dataset.normalScope || "exact", label: b.dataset.label || "" })
    .then(() => toast((b.dataset.key || b.dataset.normal || "").startsWith("anomaly|")
      ? "Marked as normal for this device: up to twice as much won't alert again, more still will. Undo it here or in Settings."
      : "Marked as normal: it won't alert again. Undo it here or in Settings."), failed("Couldn't save the rule"));
  route();
});
document.addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-ack]");
  if (!b) return;
  ev.stopPropagation();
  b.disabled = true;
  await post("/api/ack", { key: b.dataset.ack, undo: !!b.dataset.undo, snooze_h: +(b.dataset.snooze || 0) }).catch(failed("Couldn't save that"));
  route();
});

/* ---------- Explain: Claude investigates (lookups + web) or, with no key, a local model (Ollama).
   Results live on the sensor (table explanations) and in XCACHE here, and every redraw refills the slots from them,
   so an answer never vanishes when the page refreshes. Collapsed ones stay collapsed (localStorage). */
const XCACHE = new Map();   // item key -> stored explanation
const XFACTS = new Map();   // item key -> what to send
const XCLOSED = new Set(JSON.parse(localStorage.getItem("ids.xclosed") || "[]"));
const XOPENED = new Set(JSON.parse(localStorage.getItem("ids.xopened") || "[]"));
const saveClosed = () => { localStorage.setItem("ids.xclosed", JSON.stringify([...XCLOSED].slice(-300)));
  localStorage.setItem("ids.xopened", JSON.stringify([...XOPENED].slice(-300))); };
const isClosed = (key, r) => XCLOSED.has(key) || (!XOPENED.has(key) && !!r && r.status === "done" && Date.now() / 1000 - (r.ts || 0) > 6 * 3600);
const setOpen = (key, open) => { if (open) { XCLOSED.delete(key); XOPENED.add(key); } else { XCLOSED.add(key); XOPENED.delete(key); } saveClosed(); };
const MODEL_LABELS = { "claude-opus-5-5": "Claude Opus 5.5", "claude-sonnet-5-5": "Claude Sonnet 5.5", "claude-haiku-5-5": "Claude Haiku 5.5" };
const VERDICT_CLS = { "Harmless": "ok", "Probably harmless": "ok", "Worth a look": "medium", "Concerning": "high" };

function factsKey(facts) {
  const s = JSON.stringify(facts);
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return "x|" + (h >>> 0).toString(36);
}
function explainButton(facts, key) {
  if (!FEAT.explain) return "";
  key = key || factsKey(facts);
  XFACTS.set(key, facts);
  return `<button class="btn sm ghost" data-explain="${esc(key)}" title="Claude looks up the addresses and names involved and explains what this is">Explain</button><div class="xpl-slot" data-xkey="${esc(key)}"></div>`;
}
function verdictOf(text) {
  const m = (text || "").match(/^\s*\**\s*Verdict\s*\**\s*:?\s*\**\s*([^\n*]+)/i);
  if (!m) return null;
  const v = m[1].trim().toLowerCase();
  return Object.keys(VERDICT_CLS).sort((a, b) => b.length - a.length).find(k => v.startsWith(k.toLowerCase())) || null;
}
function mdLite(t) {  // **bold**, `code`, [text](https://..), "- " bullets, paragraphs: nothing else
  const inline = s => s.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  let html = "", list = false;
  for (const l of esc(t).split("\n")) {
    const m = l.match(/^\s*[-*•]\s+(.*)/);
    if (m) { if (!list) { html += "<ul>"; list = true; } html += `<li>${inline(m[1])}</li>`; continue; }
    if (list) { html += "</ul>"; list = false; }
    if (l.trim()) html += `<p>${inline(l)}</p>`;
  }
  return html + (list ? "</ul>" : "");
}
const hostOf = u => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (e) { return u; } };
function xplHTML(key) {
  const r = XCACHE.get(key);
  if (!r) return "";
  if (r.status === "running") return `<div class="explain"><span class="spin" style="vertical-align:middle"></span>
    ${r.engine === "local" ? "Asking the local model…" : "Claude is looking into it…"} <span class="dim">${esc(r.progress || "")}</span>
    <div class="faint" style="margin-top:4px">Usually 20–90 seconds. You can leave the page: it carries on and stays here.</div></div>`;
  if (r.status === "error") return `<div class="explain err"><span style="color:#ff8a82">${esc(r.error || "It didn't work.")}</span>
    <button class="btn sm ghost" data-explain="${esc(key)}" data-again="1">Try again</button>${/Settings|key/.test(r.error || "") ? ` <a href="#/settings">Settings</a>` : ""}</div>`;
  const v = verdictOf(r.text);
  let rest = v ? r.text.replace(/^\s*\**\s*Verdict[^\n]*\n?/i, "") : r.text;
  const lead = rest.match(/^\s*\**In short\**\s*:?\s*\**\s*(.+)$/im);  // the one-line summary (also on the phone alert)
  if (lead) rest = rest.replace(lead[0], "");
  const body = (lead ? `<p><b>${esc(lead[1].replace(/\*+\s*$/, "").trim())}</b></p>` : "") + mdLite(rest);
  const u = r.usage || {};
  const meta = [r.engine === "claude" ? (MODEL_LABELS[r.model] || r.model) : `${r.model} (local model), no lookups`,
    u.tool_calls ? `${u.tool_calls} lookup${u.tool_calls > 1 ? "s" : ""}` : "", u.searches ? `${u.searches} web search${u.searches > 1 ? "es" : ""}` : "",
    r.cost ? `about $${r.cost < 0.1 ? r.cost.toFixed(3) : r.cost.toFixed(2)}` : ""].filter(Boolean).join(" · ");
  return `<details class="explain xpl" data-xkey="${esc(key)}"${isClosed(key, r) ? "" : " open"}>
    <summary>${v ? `<span class="chip ${VERDICT_CLS[v]}">${esc(v)}</span>` : ""}<b>${r.engine === "claude" ? "Claude's take" : "Local model's take"}</b><span class="faint">${esc(ago(r.ts))}</span></summary>
    <div class="xbody">${body}</div>
    ${r.sources && r.sources.length ? `<div class="xsrc">Sources: ${r.sources.map(s => `<a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer" title="${esc(s.title || s.url)}">${esc(hostOf(s.url))}</a>`).join(" · ")}</div>` : ""}
    ${u.note ? `<div class="faint" style="margin-top:6px">${esc(u.note)}</div>` : ""}
    <div class="faint xmeta">${esc(meta)} · <a href="#" data-explain="${esc(key)}" data-again="1">Ask again</a>${r.engine !== "claude" ? ` · <a href="#/settings">Use Claude</a>` : ""} · AI can be wrong</div>
  </details>`;
}
function paintX(key) {
  const sel = CSS.escape(key);
  $$(`.xpl-slot[data-xkey="${sel}"]`).forEach(s => { s.dataset.filled = "1"; s.innerHTML = xplHTML(key); });
  const r = XCACHE.get(key);
  $$(`button[data-explain="${sel}"]:not([data-again])`).forEach(b => {
    b.disabled = !!r && r.status === "running";
    b.textContent = !r || r.status === "error" ? "Explain" : r.status === "running" ? "Explaining…" : isClosed(key, r) ? "Show explanation" : "Hide explanation";
  });
}
async function fetchX(keys) {
  for (let i = 0; i < keys.length; i += 40) {
    const got = await api("/api/explanations?" + keys.slice(i, i + 40).map(k => "k=" + encodeURIComponent(k)).join("&")).catch(() => ({}));
    for (const [k, r] of Object.entries(got)) { XCACHE.set(k, r); paintX(k); }
  }
  pollX();
}
let pollXT = null;
function pollX() {  // while any explanation is being written, ask the Pi for news every 2.5 s
  if (pollXT) return;
  const running = [...XCACHE].filter(([, r]) => r.status === "running").map(([k]) => k);
  if (running.length) pollXT = setTimeout(async () => { pollXT = null; await fetchX(running); }, 2500);
}
let hydrateT = null;
function hydrateX() {  // new slots after any redraw: fill from the cache at once, fetch the rest
  const need = [];
  for (const s of $$(".xpl-slot:not([data-filled])")) {
    const k = s.dataset.xkey;
    s.dataset.filled = "1";
    if (XCACHE.has(k)) paintX(k); else need.push(k);
  }
  if (need.length) fetchX([...new Set(need)]);
}
/* ---------- who runs each internet address (DB-IP's ASN database on the sensor, offline): every public IPv4 on any
   page gets its owner after it ("203.0.113.7 · Example Corp"), full name and AS number on hover. */
const OWNERS = new Map();  // ip -> {short, org, asn} | null
const PUBLIC_V4 = /^(?!(10|127|0)\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|(22[4-9]|2[3-5]\d)\.)(\d{1,3}\.){3}\d{1,3}$/;
const IP_SPLIT = /(\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b)/;
const SKIP_IPS = "input, textarea, select, option, script, style, svg, .pre, .ipx, .explain, .xpl-slot, .tip, nav";
function markOwners() {
  const root = main();
  if (!root) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, { acceptNode: n =>
    n.parentElement && !n.parentElement.closest(SKIP_IPS) && /\d{1,3}(\.\d{1,3}){3}/.test(n.nodeValue) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT });
  const texts = [];
  for (let n; (n = walker.nextNode());) texts.push(n);
  for (const t of texts) {
    const parts = t.nodeValue.split(IP_SPLIT);
    if (!parts.some(x => PUBLIC_V4.test(x.split(":")[0]))) continue;
    const frag = document.createDocumentFragment();
    for (const x of parts) {
      const ip = x.split(":")[0];
      if (x && PUBLIC_V4.test(ip)) {
        const s = document.createElement("span");
        s.className = "ipx";
        s.dataset.ip = ip;
        s.textContent = x;
        frag.appendChild(s);
      } else if (x) frag.appendChild(document.createTextNode(x));
    }
    t.replaceWith(frag);
  }
  const todo = $$(".ipx:not([data-own])", root);
  const need = [...new Set(todo.map(s => s.dataset.ip).filter(ip => !OWNERS.has(ip)))];
  const fill = () => todo.forEach(s => {
    if (!s.isConnected || s.dataset.own) return;
    const o = OWNERS.get(s.dataset.ip);
    if (o === undefined) return;
    s.dataset.own = "1";
    if (o && o.short) {
      s.title = `${o.org}${o.asn ? " (AS" + o.asn + ")" : ""}`;
      s.insertAdjacentHTML("beforeend", `<span class="own"> · ${esc(o.short)}</span>`);
    }
  });
  if (!need.length) return fill();
  (async () => {
    for (let i = 0; i < need.length; i += 150) {
      const got = await api("/api/owners?" + need.slice(i, i + 150).map(ip => "ip=" + ip).join("&")).catch(() => ({}));
      for (const ip of need.slice(i, i + 150)) OWNERS.set(ip, got[ip] || null);
    }
    fill();
  })();
}
new MutationObserver(() => { clearTimeout(hydrateT); hydrateT = setTimeout(() => { hydrateX(); markOwners(); }, 50); })
  .observe(document.body, { childList: true, subtree: true });
document.addEventListener("toggle", ev => {  // remember a collapsed explanation
  const d = ev.target;
  if (!d.matches || !d.matches("details.xpl")) return;
  const k = d.dataset.xkey;
  if (d.open === isClosed(k, XCACHE.get(k))) setOpen(k, d.open);
  $$(`button[data-explain="${CSS.escape(k)}"]:not([data-again])`).forEach(b => { if (!b.disabled) b.textContent = d.open ? "Hide explanation" : "Show explanation"; });
}, true);
document.addEventListener("click", async ev => {
  const b = ev.target.closest("[data-explain]");
  if (!b) return;
  ev.stopPropagation();
  ev.preventDefault();
  const key = b.dataset.explain;
  const r = XCACHE.get(key);
  if (r && r.status === "done" && !b.dataset.again) {  // already explained: show / hide it
    setOpen(key, isClosed(key, r));
    return paintX(key);
  }
  if (r && r.status === "running") return;
  setOpen(key, true);
  XCACHE.set(key, { status: "running", progress: "Starting…", engine: "claude", ts: Date.now() / 1000 });
  paintX(key);
  try {
    const got = await post("/api/explain", { key, facts: XFACTS.get(key) || {} });
    if (got) XCACHE.set(key, got);
  } catch (e) {
    XCACHE.set(key, { status: "error", error: e.message });
  }
  paintX(key);
  pollX();
});

/* ---------- Blocking through UniFi (UNIFI_BLOCKING=yes). A "Block…" menu on alerts and findings: cut a device off the
   internet, or block an internet address the item names, for an hour, a day, a week or until you unblock it. The
   sensor's helper makes the UniFi rule and removes it when the time is up; the panel above lists what's in place. */
const PRIVATE4 = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|2(2[4-9]|[3-5]\d)\.)/;
const isMacAddr = d => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(d || "");
function publicIps(text) {
  const out = [];
  for (const m of String(text || "").matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
    const ip = m[1];
    if (ip.split(".").every(n => +n <= 255) && !PRIVATE4.test(ip) && !out.includes(ip)) out.push(ip);
  }
  return out.slice(0, 2);
}
const HOURS_CHOICES = [[1, "1 hour"], [24, "1 day"], [168, "1 week"], [0, "until I unblock it"]];
function blockMenu(mac, macName, text, reason) {
  if (!FEAT.blocking) return "";
  const ips = publicIps(text);
  if (!isMacAddr(mac) && !ips.length) return "";
  const row = (action, target, label) => `<div><span class="dim">${label}</span> ${HOURS_CHOICES.map(([h, l]) =>
    `<button class="btn sm ghost" data-block="${action}" data-target="${esc(target)}" data-hours="${h}" data-label="${esc(label)}" data-reason="${esc((reason || "").slice(0, 200))}">${l}</button>`).join(" ")}</div>`;
  return `<details class="blk"><summary class="btn sm ghost" title="Block through UniFi: the rule is made on your router and removed when the time is up">Block…</summary><div class="blkm">
    ${isMacAddr(mac) ? row("block_device", mac, `Cut ${macName || mac} off the internet:`) : ""}
    ${ips.map(ip => row("block_address", ip, `Block ${ip} for every device:`)).join("")}</div></details>`;
}
async function paintBlocks() {
  const el = $("#blocks");
  if (!el) return;
  const r = await api("/api/blocks").catch(() => null);
  if (!r || !$("#blocks")) return;
  const active = r.blocks.filter(b => b.state === "active");
  const failed = r.blocks.filter(b => b.state === "failed" && Date.now() / 1000 - (b.ended || 0) < 86400);
  const until = b => b.expires ? "until " + tshort(b.expires) : "until you unblock it";
  const what = b => b.action === "block_device" ? `${esc(b.label || b.target)} cut off the internet` : `${esc(b.target)} blocked for every device`;
  el.innerHTML = !active.length && !r.pending.length && !failed.length ? "" : `<div class="blocks">
    ${active.map(b => `<div class="it"><span class="chip ok">blocked</span><div><div class="tt">${what(b)}</div>
      <div class="dd">${until(b)} · by ${esc(b.by || "you")}${b.reason ? " · " + esc(b.reason) : ""}${b.error ? ` · <span class="bad">${esc(b.error)}</span>` : ""}</div></div>
      <div><button class="btn sm" data-unblock="${esc(b.id)}" data-label="${esc(b.label || b.target)}">Unblock</button></div></div>`).join("")}
    ${r.pending.map(p => `<div class="it"><span class="chip">waiting</span><div><div class="tt">${esc(p.action === "unblock" ? "Unblocking…" : (p.action === "block_device" ? "Cutting off " : "Blocking ") + p.target)}</div>
      <div class="dd">${r.helper_ok ? "the sensor makes the UniFi rule within a minute" : "the sensor's blocking helper hasn't run lately: check sudo systemctl status ids-respond.path"}</div></div><div></div></div>`).join("")}
    ${failed.map(b => `<div class="it"><span class="chip high">not done</span><div><div class="tt">${esc(b.target || "")}</div><div class="dd">${esc(b.error || "")}</div></div><div></div></div>`).join("")}
  </div>`;
  if (r.pending.length) setTimeout(paintBlocks, 4000);
}
document.addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-block]");
  if (!b) return;
  ev.stopPropagation();
  const h = +b.dataset.hours, howLong = h ? HOURS_CHOICES.find(c => c[0] === h)[1] : "until you unblock it";
  const sure = b.dataset.block === "block_device"
    ? `${b.dataset.label.replace(/:$/, "")} for ${howLong}?\n\nYour router will drop everything it sends to the internet. It can still reach your own devices. Undo it any time with Unblock.`
    : `${b.dataset.label.replace(/:$/, "")} ${h ? "for " + howLong : howLong}?\n\nYour router will drop every connection from home to that address. If it belongs to a big cloud or CDN (Cloudflare, Amazon, Google, Microsoft), other sites on the same address are blocked too. Undo it any time with Unblock.`;
  if (!confirm(sure)) return;
  b.disabled = true;
  await post("/api/block", { action: b.dataset.block, target: b.dataset.target, hours: h, reason: b.dataset.reason || "" })
    .then(() => { toast("Asked the sensor to make the UniFi rule: it shows above when it's in place."); b.closest("details").open = false; },
          failed("Couldn't ask for the block"));
  b.disabled = false;
  paintBlocks();
});
document.addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-unblock]");
  if (!b) return;
  ev.stopPropagation();
  if (!confirm(`Unblock ${b.dataset.label}? The UniFi rule is removed.`)) return;
  b.disabled = true;
  await post("/api/block", { action: "unblock", target: b.dataset.unblock }).then(() => toast("Asked the sensor to remove the rule."),
    failed("Couldn't ask for the unblock"));
  paintBlocks();
});

function attentionList(items, acked) {
  const one = it => `<div class="it ${it.severity}">${sevChip(it.severity)}
    <div><div class="tt">${it.type === "alert" ? `<a href="#/alerts?sig=${it.sig_id}&sev=0">${esc(it.title)}</a>` : it.type === "finding" ? `<a href="#/findings">${esc(it.title)}</a>` : esc(it.title)}</div><div class="dd">${esc(it.detail)}</div>${noteLine(it.device_note)}
    <div style="margin-top:6px">${it.blocked ? `<span class="acts"><span class="chip ok" title="Your UniFi rule &quot;${esc(it.blocked)}&quot; blocks this device and the capture shows nothing got through">blocked by your UniFi rule</span></span>` : ackButtons(it.key, it.acked, it.snoozed_until, it.normal, it.any_device, `${it.title}: ${it.detail}`)} ${it.blocked ? "" : blockMenu(it.device_mac || it.device, "", it.detail, it.title)} ${explainButton({ what: it.type === "alert" ? "Suricata alert (needs attention)" : it.type, title: it.title, detail: it.detail, severity: it.severity, times: it.n, when: tstr(it.ts), sid: it.sig_id || "" }, it.key)}</div></div>
    <div class="dim nowrap" title="${tstr(it.ts)}">${it.n > 1 ? it.n + "× · " : ""}${ago(it.ts)}</div></div>`;
  const head = items.length ? `<div class="att">${items.map(one).join("")}</div>`
    : `<div class="allgood"><svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg> Nothing needs attention</div>`;
  const tail = acked && acked.length ? `<details style="margin-top:10px"><summary class="dim" style="cursor:pointer">${acked.length} acknowledged, snoozed or blocked</summary><div class="att" style="margin-top:8px">${acked.map(one).join("")}</div></details>` : "";
  return head + tail;
}

async function pageAlerts() {
  const p = hashParams();
  const hours = +(p.get("hours") || pref("hours", 24));
  const sev = p.has("sev") ? p.get("sev") : pref("alertsev", "3");
  const q = p.get("q") || "";
  const sig = p.get("sig") || "";
  main().innerHTML = `<div class="head"><h1>Alerts</h1><span class="sub">Suricata signature matches</span>
    <div class="tools">${hoursSeg(hours, v => { setPref("hours", v); go("alerts", { sev, q, sig, hours: v }); })}
    ${seg("sev", [["", "All"], ["3", "Hide info"], ["2", "Important"]], sev, v => { setPref("alertsev", v); go("alerts", { sev: v || "0", q, hours }); })}</div></div>
    <form class="search" id="f"><input class="in" name="q" placeholder="Filter by signature, IP or host…" value="${esc(q)}"><button class="btn">Filter</button>
    ${sig ? `<a class="btn ghost" href="#/alerts">Show all signatures</a>` : ""}</form>
    <div id="out">${loading()}</div>`;
  $("#f").onsubmit = e => { e.preventDefault(); go("alerts", { q: e.target.q.value, sev, hours }); };
  const tok = routeToken;
  const r = await api(`/api/alerts?hours=${hours}&sev=${sev === "0" ? "" : sev}&q=${encodeURIComponent(q)}&sig=${sig}`);
  if (tok !== routeToken) return;
  const byS = {};
  for (const e of r.events) (byS[e.sig_id] = byS[e.sig_id] || []).push(e);
  const hiddenNote = r.hidden && r.hidden.n ? `<div class="dim" style="margin:10px 2px">${fmtN(r.hidden.n)} lower-rated alert${r.hidden.n === 1 ? "" : "s"} (${r.hidden.kinds} kind${r.hidden.kinds === 1 ? "" : "s"}) ${r.hidden.n === 1 ? "is" : "are"} hidden by this filter. <a href="#" id="showall">Show all</a></div>` : "";
  const bindShowAll = () => { const a = $("#showall"); if (a) a.onclick = e => { e.preventDefault(); setPref("alertsev", ""); go("alerts", { sev: "0", q, hours }); }; };
  if (!r.groups.length) { $("#out").innerHTML = `<div class="card empty">No alerts in this time range${sev && sev !== "0" ? " at this severity" : ""}.</div>${hiddenNote}`; bindShowAll(); return; }
  $("#out").innerHTML = hiddenNote + r.groups.map(g => `<div class="grp ${g.muted ? "muted" : ""} ${sig ? "open" : ""}" data-sig="${g.sig_id}">
    <div class="gh">${sevChip(g.rank)}<div><b>${esc(g.signature)}</b><div class="dim" style="font-size:12.5px">${esc(g.category || "")}${g.sig_sev ? " · rated " + esc(g.sig_sev) : ""} · sid ${g.sig_id} · ${g.srcs} source(s) → ${g.dsts} destination(s)</div></div>
      <div class="dim nowrap">${fmtN(g.n)}× · last ${ago(g.last)}</div>
      <div class="nowrap">${g.rank <= 2 ? ackButtons(g.key, g.acked, null, g.normal, false, g.signature) : ""}
      <button class="btn sm ghost mute" title="${g.muted ? "Show this alert again" : "Never show this rule in Needs attention or on your phone (still recorded)"}">${g.muted ? "Unmute" : "Mute rule"}</button></div></div>
    <div class="gb">${alertTable(byS[g.sig_id] || [])}</div></div>`).join("");
  bindShowAll();
  $$(".grp").forEach(el => {
    $(".gh", el).onclick = e => { if (!e.target.closest("button")) el.classList.toggle("open"); };
    $(".mute", el).onclick = async () => {
      const g = r.groups.find(x => String(x.sig_id) === el.dataset.sig);
      await post("/api/mute", { sig_id: g.sig_id, signature: g.signature, undo: g.muted }).catch(failed("Couldn't change the mute"));
      route();
    };
  });
}

const ALERT_EV = new Map();
let alertSeq = 0;
document.addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-alert]");
  if (!b) return;
  const tr = b.closest("tr"), next = tr.nextElementSibling;
  if (next && next.classList.contains("detail")) { next.remove(); return; }
  const e = ALERT_EV.get(+b.dataset.alert);
  const row = document.createElement("tr");
  row.className = "detail";
  row.innerHTML = `<td colspan="${tr.children.length}"><div class="dim">Loading the rule…</div></td>`;
  tr.after(row);
  const r = await api("/api/rule?sid=" + e.sig_id).catch(() => ({ rule: "" }));
  row.firstElementChild.innerHTML = `<div class="grid" style="gap:10px">
    <div><div class="dim">The rule that fired (sid ${e.sig_id})</div><div class="pre">${esc(r.rule || "Not in the current rule set (it may have been updated or turned off).")}</div></div>
    ${e.http_url ? `<div><div class="dim">Web address</div><div class="pre">${esc(e.http_url)}</div></div>` : ""}
    ${e.payload ? `<div><div class="dim">What the packet said (readable part)</div><div class="pre">${esc(e.payload)}</div></div>` : `<div class="dim">No packet text was kept for this one (encrypted, or the match was on the connection itself).</div>`}
    <div class="dim">${e.community_id ? `Community ID <span class="mono">${esc(e.community_id)}</span> · ` : ""}${e.vlan ? `VLAN ${e.vlan} · ` : ""}${esc(e.app_proto || e.proto || "")}</div>
    <div>${explainButton({ what: "Suricata alert", signature: e.signature, category: e.category, rated: e.sig_sev || "", from: `${e.src_name || ""} ${e.src_ip}:${e.src_port || ""}`, to: `${e.dest_name || ""} ${e.dest_ip}:${e.dest_port || ""}`, host: e.host || "", app: e.app_proto || e.proto || "", url: e.http_url || "", payload: (e.payload || "").slice(0, 400), unifi_blocked_it_too: e.udm_blocked ? "yes" : "", when: tstr(e.ts), sid: e.sig_id }, `alertev|${e.sig_id}|${e.src_ip}|${e.dest_ip}`)}</div></div>`;
});

function alertTable(events, withSig) {
  events = events.slice(0, 100);
  events.forEach(e => { e._id = ++alertSeq; ALERT_EV.set(e._id, e); });
  return table([
    ...(withSig ? [{ h: "", f: e => sevChip(e.rank) }, { h: "Alert", f: e => `<a href="#/alerts?sig=${e.sig_id}&sev=0&hours=336">${esc(e.signature)}</a>` }] : []),
    { h: "Time", f: e => `<span class="nowrap" title="${tstr(e.ts)}">${tstr(e.ts)}</span>` },
    { h: "From", f: e => who(e.src_name, e.src_ip + (e.src_port ? ":" + e.src_port : "")) },
    { h: "To", f: e => who(e.dest_name, e.dest_ip + (e.dest_port ? ":" + e.dest_port : "")) },
    { h: "Host / app", f: e => `<span class="trunc" title="${esc(e.host || "")}">${esc(e.host || "")}</span> <span class="faint">${esc(e.app_proto && e.app_proto !== "failed" ? e.app_proto : e.proto || "")}</span>${e.udm_blocked ? ` <span class="chip ok" title="The UniFi gateway's intrusion prevention stopped this connection too">UniFi blocked it</span>` : ""}` },
    { h: "", f: e => `<span class="nowrap"><button class="btn sm" data-alert="${e._id}">Why?</button> ${pcapLink({ ts: e.ts - 60, end: e.ts + 60, a: e.src_ip, b: e.dest_ip, ap: e.src_port, bp: e.dest_port })}
       ${e.community_id ? `<a class="btn sm ghost" href="#/search?q=${encodeURIComponent(e.community_id)}&hours=336">Connection</a>` : ""}</span>` },
  ], events, { empty: "No recent events (older ones were trimmed)" });
}

let fFilter = "";   // what's typed into Findings' filter: kept across the page's own redraws
async function pageFindings() {
  const p = hashParams();
  const hours = +(p.get("hours") || 168);
  const showAck = p.get("acked") === "1", showInfo = p.get("all") === "1";
  main().innerHTML = `<div class="head"><h1>Findings</h1><span class="sub">What the behaviour analysis noticed</span>
    <div class="tools">${seg("fh", [[24, "24 h"], [168, "7 days"], [720, "30 days"]], hours, v => go("findings", { hours: v, acked: showAck ? 1 : "", all: showInfo ? 1 : "" }))}
    <label class="dim"><input type="checkbox" id="ack" ${showAck ? "checked" : ""}> Show ones marked fine</label>
    <label class="dim"><input type="checkbox" id="info" ${showInfo ? "checked" : ""}> Include notes</label></div></div>
    <div class="search"><input class="in" id="fq" placeholder="Filter by device, kind or any word…" value="${esc(fFilter)}"></div>
    <div class="dim" id="fsum" style="margin:-4px 2px 10px"></div>
    <div id="out">${loading()}</div>`;
  $("#ack").onchange = e => go("findings", { hours, acked: e.target.checked ? 1 : "", all: showInfo ? 1 : "" });
  $("#info").onchange = e => go("findings", { hours, acked: showAck ? 1 : "", all: e.target.checked ? 1 : "" });
  const tok = routeToken;
  const r = await api(`/api/findings?hours=${hours}&all=${showInfo ? 1 : 0}`);
  if (tok !== routeToken) return;
  const rows = r.findings.filter(f => showAck || !f.acked);
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  rows.sort((a, b) => rank[a.severity] - rank[b.severity] || b.last - a.last);
  const isMac = d => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(d || "");
  const one = f => `<div class="it ${esc(f.severity)}">${sevChip(f.severity)}
    <div><div class="tt">${esc(f.title || f.kind.replace(/_/g, " "))}</div><div class="dd">${esc(f.detail)}</div>${noteLine(f.device_note)}
      <div class="row">${ackButtons(f.key, f.acked, f.snoozed_until, f.normal, f.any_device, `${f.title || f.kind}: ${f.detail}`)}
        ${blockMenu(f.device_mac || (isMac(f.device) ? f.device : ""), f.device_name, f.detail, f.title || f.kind)}
        ${isMac(f.device) ? `<a class="btn sm ghost" href="#/device/${encodeURIComponent(f.device)}${f.kind === "anomaly" ? "?tab=Behaviour" : ""}">Open ${esc(f.device_name || "the device")}</a>` : ""}
        ${explainButton({ what: "finding from the behaviour analysis", title: f.title || f.kind, detail: f.detail, severity: f.severity, times: f.n, first: tstr(f.first), last: tstr(f.last), device: f.device || "" }, f.key)}</div></div>
    <div class="dim nowrap">${f.n > 1 ? f.n + "× · " : ""}${ago(f.last)}<div class="faint">first ${tstr(f.first)}</div></div></div>`;
  const draw = () => {
    const q = fFilter.toLowerCase().trim();
    const shown = q ? rows.filter(f => [f.title, f.detail, f.device, f.device_name, f.kind, f.severity].join(" ").toLowerCase().includes(q)) : rows;
    const n = sev => shown.filter(f => f.severity === sev).length;
    const parts = [["high", n("high")], ["medium", n("medium")], ["low", n("low")], ["note", n("info")]].filter(x => x[1]).map(([l, c]) => `${c} ${l}${l === "note" && c > 1 ? "s" : ""}`);
    $("#fsum").textContent = rows.length ? `${shown.length}${q ? ` of ${rows.length}` : ""} finding${shown.length === 1 ? "" : "s"}${parts.length ? ": " + parts.join(" · ") : ""}` : "";
    $("#out").innerHTML = shown.length ? `<div class="att fnd">${shown.map(one).join("")}</div>`
      : rows.length ? `<div class="card empty">Nothing matches “${esc(fFilter)}”.</div>`
      : `<div class="card empty">No findings${showAck ? "" : " needing a look"} in this time range. Checks for new devices, new domains and unusual behaviour start after a short learning period.</div>`;
  };
  draw();
  $("#fq").oninput = e => { fFilter = e.target.value; draw(); };
}

async function pageDevices() {
  const hours = +pref("hours", 24);
  main().innerHTML = `<div class="head"><h1>Devices</h1><span class="sub">Everything that talked through the uplink</span>
    <div class="tools">${hoursSeg(hours, v => { setPref("hours", v); route(); })}</div></div>
    <div class="search"><input class="in" id="flt" placeholder="Filter by name, IP, MAC or network…"></div>
    <div class="card" id="out">${loading()}</div>`;
  const tok = routeToken;
  const r = await api("/api/devices?hours=" + hours);
  if (tok !== routeToken) return;
  const draw = f => {
    const rows = r.devices.filter(d => !f || [d.name, d.ip, d.mac, d.net, d.vendor].join(" ").toLowerCase().includes(f));
    $("#out").innerHTML = table([
      { h: "Device", s: d => (d.name || d.ip || "").toLowerCase(), f: d => `<span title="${esc(d.vendor || "")}">${devLink(d.mac, d.name || d.ip)}</span>${d.first_seen && Date.now() / 1000 - d.first_seen < 86400 ? ' <span class="chip medium">new</span>' : ""}<div class="faint mono">${esc(d.mac)}</div>` },
      { h: "Network", s: d => `${d.net || ""} ${v4(d.ips)[0] || ""}`, f: d => `${esc(d.net || "")}<div class="faint mono">${esc(v4(d.ips).join(", "))}</div>` },
      { h: "Download", num: 1, s: d => +d.down || 0, f: d => fmtB(d.down) },
      { h: "Upload", num: 1, s: d => +d.up || 0, f: d => fmtB(d.up) },
      { h: "Local", num: 1, s: d => +d.local || 0, f: d => fmtB(d.local) },
      { h: "Conns", num: 1, s: d => +d.n || 0, f: d => fmtN(d.n) },
      { h: "Destinations", num: 1, s: d => +d.dests || 0, f: d => fmtN(d.dests) },
      { h: "Alerts", num: 1, s: d => +d.alerts || 0, f: d => d.alerts ? `<span class="chip medium">${d.alerts}</span>` : `<span class="faint">0</span>` },
      { h: "Behaviour", s: d => d.model ? (d.model.flagged_24h || 0) * 1000 + (d.model.score || 0) : -1, f: d => modelChip(d.model) },
      ...(FEAT.unifi ? [{ h: "UniFi", s: d => !d.unifi ? 0 : !d.unifi.known ? 3 : d.unifi.issues && d.unifi.issues.length ? 2 : 1, f: d => unifiChip(d.unifi) }] : []),
      { h: "Last seen", cls: "nowrap dim", s: d => +d.last || 0, f: d => ago(d.last) },
    ], rows, { id: "devices", rowAttr: d => `class="click" data-mac="${esc(d.mac)}"` });
    $$("tr[data-mac]").forEach(tr => tr.onclick = e => { if (!e.target.closest("a")) location.hash = "#/device/" + encodeURIComponent(tr.dataset.mac); });
  };
  draw("");
  $("#flt").oninput = e => draw(e.target.value.toLowerCase().trim());
}

function unifiChip(u) {
  if (!u) return `<span class="faint">—</span>`;
  if (!u.known) return `<span class="chip medium" title="${esc(u.issues.join("; "))}">not in UniFi</span>`;
  if (u.issues && u.issues.length) return `<span class="chip low" title="${esc(u.issues.join("; "))}">differs</span>`;
  return `<span class="chip ok" title="UniFi's name${u.ip ? ", IP" : ""}${u.network ? " and network" : ""} match what the capture sees">matches</span>`;
}

function modelChip(m) {
  if (!m) return `<span class="faint">—</span>`;
  if (m.flagged_24h) return `<span class="chip medium" title="unusual hours in the last 24 h">${m.flagged_24h} unusual</span>`;
  if ((m.hours || 0) < 36) return `<span class="faint" title="active hours learned so far">learning ${m.hours || 0}/36</span>`;
  return m.score === null || m.score === undefined ? `<span class="chip ok">normal</span>`
    : `<span class="chip ${m.score >= 70 ? "medium" : "ok"}" title="how unusual its latest hour was (0-100)">${m.score >= 70 ? "odd" : "normal"} · ${m.score}</span>`;
}

const FEAT_LABEL = { out: ["Upload", "b"], inb: ["Download", "b"], conns: ["Connections", "n"], dests: ["Internet destinations", "n"],
  ports: ["Internet ports", "n"], ccs: ["Countries", "n"], lpeers: ["Local devices reached", "n"], failed: ["Failed attempts", "n"],
  dns: ["DNS lookups", "n"], nx: ["Names that don't exist", "n"], newd: ["New destinations", "n"] };
const PARTS = ["Midnight–4 AM", "4–8 AM", "8 AM–noon", "Noon–4 PM", "4–8 PM", "8 PM–midnight"];
const fv = (k, v) => FEAT_LABEL[k] && FEAT_LABEL[k][1] === "b" ? fmtB(v) : fmtN(Math.round(v));

async function behaviourTab(mac, el) {
  el.innerHTML = loading();
  const b = await api("/api/behaviour?mac=" + encodeURIComponent(mac) + "&days=7");
  if (!b.available) { el.innerHTML = `<div class="empty">The learning model hasn't run yet.</div>`; return; }
  const status = b.hours < b.need ? `Learning: ${b.hours} of ${b.need} active hours so far. Unusual hours are flagged once it knows this device's normal.`
    : b.forest ? `Trained on ${b.hours} active hours of this device. Both views are on: usual values by time of day, and an Isolation Forest that knows its normal combinations.`
    : `Baseline ready (${b.hours} hours). The second model (Isolation Forest) joins at ${b.need_forest} hours.`;
  const flagged = b.scores.filter(s => s.flagged);
  el.innerHTML = `<p class="dim" style="margin-top:0">${esc(status)}</p>
    <h2>How unusual each hour was <span class="r dim">0 = its normal, 100 = far outside it</span></h2><div id="bchart"></div>
    <h2 style="margin-top:18px">Unusual hours</h2>
    ${table([{ h: "When", cls: "nowrap dim", f: s => tstr(s.endt - 3600) }, { h: "Score", num: 1, f: s => s.score },
      { h: "What was different", f: s => (s.reasons.reasons || []).map(([k, raw, usual]) => `${esc(FEAT_LABEL[k] ? FEAT_LABEL[k][0] : k)}: <b>${fv(k, raw)}</b> <span class="dim">(usually ~${fv(k, usual)})</span>`).join("<br>") }],
      flagged.slice().reverse(), { empty: "None in the last 7 days." })}
    <h2 style="margin-top:18px">Its usual hour</h2>
    ${Object.keys(b.parts).length ? `<div class="wrapx"><table class="tbl"><thead><tr><th></th>${Object.keys(b.parts).map(p => `<th class="num">${PARTS[p]}</th>`).join("")}</tr></thead>
      <tbody>${Object.keys(FEAT_LABEL).map(k => `<tr><td>${FEAT_LABEL[k][0]}</td>${Object.keys(b.parts).map(p => `<td class="num">${fv(k, b.parts[p][k] || 0)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
      : `<div class="empty">Shown once it has a few hours in each part of the day.</div>`}`;
  const pts = b.scores.filter(s => s.score !== null).map(s => [s.endt, s.score]);
  lineChart($("#bchart"), pts, { fmt: v => v.toFixed(0), height: 150, color: "#d29922", id: "beh" });
}

/* Connection health: the device's downloads per 5 minutes beside its Wi-Fi record (ids-unifi-sync --wifi, with
   UniFi on), so "the video keeps stopping" can be traced afterwards: cut-off downloads, servers resending, the access
   point it was on, its signal and how much of what that access point sent it had to be resent. */
const BANDS = { ng: "2.4 GHz", na: "5 GHz", "6e": "6 GHz" };
function wifiCell(w) {
  if (!w) return `<span class="faint">—</span>`;
  if (!w.ap) return `<span class="dim">not on Wi-Fi</span>`;  // UniFi lists a client for a moment after it leaves
  const little = w.down_bytes != null && w.down_bytes < 1e6;  // app.py's WIFI_BUSY_BYTES: too few sends to judge
  return `${esc(w.ap || "?")} <span class="dim">${esc(BANDS[w.band] || w.band || "")} ch ${esc(String(w.channel ?? "?"))} · ${esc(String(w.signal ?? "?"))} dBm · ${Math.round((w.tx_rate || 0) / 1000)}/${Math.round((w.rx_rate || 0) / 1000)} Mbit/s</span>` +
    (w.resent_pct != null ? ` <span class="chip${w.resent_bad ? " high" : ""}" title="Share of the access point's sends to it that had to be sent again${little ? ": it sent this device too little in these 5 minutes to judge" : ""}">${Math.round(w.resent_pct)}% resent</span>${little ? ` <span class="faint">of ${fmtB(w.down_bytes)}</span>` : ""}` : "");
}
const HEALTH_FLAGS = { restarting: ["high", "downloads struggling"], wifi: ["high", "Wi-Fi"], dns: ["medium", "DNS failing"] };
async function healthTab(mac, hours, el) {
  el.innerHTML = loading();
  const h = await api(`/api/health?mac=${encodeURIComponent(mac)}&hours=${hours}`);
  const ev = e => e.kind === "moved" ? `moved from ${esc(e.ap_from || "?")} to <b>${esc(e.ap || "?")}</b>` : e.kind === "connected" ? `connected to <b>${esc(e.ap || "?")}</b>` : `disconnected from ${esc(e.ap || "?")}${e.detail && (e.detail.connected_for || "").trim() ? ` <span class="dim">after ${esc(e.detail.connected_for.trim())}</span>` : ""}`;
  const noWifi = !FEAT.unifi ? "No Wi-Fi record: it comes from UniFi (UNIFI=yes in site.env)" : h.wifi_first ? "No samples in this time (wired, or not connected)" : "No Wi-Fi record yet: it starts once ids-wifi.timer has run";
  el.innerHTML = `<p class="dim" style="margin-top:0">Its internet downloads every 5 minutes${FEAT.unifi ? " beside its Wi-Fi: which access point, the signal, the link speed both ways and how much of what the access point sent it had to be sent again" : ""}.
      Servers resending a lot of a device's downloads together with a high Wi-Fi resent share mean a bad Wi-Fi link; with clean Wi-Fi the trouble is further out (the internet line or the server). A download counts as cut off only when it was reset before either side closed it. The same report on the sensor: <span class="mono">sudo ids-pi health "${esc(h.name || mac)}" --at HH:MM</span>.</p>
    <div class="kv"><span class="k">Wi-Fi now</span><span>${h.wifi_last ? wifiCell(h.wifi_last) : `<span class="dim">${noWifi}</span>`}</span>
      ${h.joined ? `<span class="k">Before that</span><span>${esc(tstr(h.joined.t))}: ${ev(h.joined)}${h.joined.signal != null ? ` <span class="dim">at ${esc(String(h.joined.signal))} dBm</span>` : ""}</span>` : ""}</div>
    <h2 style="margin-top:16px">What stands out</h2>
    ${h.notes.length ? `<ul style="margin:4px 0 0 18px;padding:0">${h.notes.map(n => `<li style="margin:4px 0">${esc(n)}</li>`).join("")}</ul>` : `<div class="empty">Nothing in this time: downloads ran through${FEAT.unifi ? " and the Wi-Fi was fine" : ""}.</div>`}
    <h2 style="margin-top:18px">Downloaded every 5 minutes</h2><div id="hchart"></div>
    <h2 style="margin-top:18px">Every 5 minutes</h2>
    ${table([
      { h: "Time", cls: "nowrap dim", s: x => x.t, f: x => tshort(x.t) },
      { h: "Down", num: 1, s: x => x.down, f: x => fmtB(x.down) },
      { h: "Conns", num: 1, s: x => x.conns, f: x => fmtN(x.conns) },
      { h: "Downloads", num: 1, s: x => x.big, f: x => x.big || `<span class="faint">0</span>` },
      { h: "Cut off", num: 1, s: x => x.reset_dev + x.reset_srv, f: x => x.reset_dev + x.reset_srv ? `${x.reset_dev + x.reset_srv} <span class="dim">(${x.reset_dev}/${x.reset_srv})</span>` : `<span class="faint">0</span>` },
      { h: "Resent", num: 1, s: x => x.resent_srv, f: x => x.resent_srv || x.resent_dev ? `≥${x.resent_srv} <span class="dim">/ ${x.resent_dev}</span>` : `<span class="faint">0</span>` },
      { h: "Speed", num: 1, s: x => x.rate || 0, f: x => x.rate ? fmtBps(x.rate) : `<span class="faint">—</span>` },
      ...(FEAT.unifi ? [{ h: "Wi-Fi", f: x => wifiCell(x.wifi) }] : []),
      { h: "", f: x => x.flags.map(f => `<span class="chip ${(HEALTH_FLAGS[f] || [""])[0]}">${esc((HEALTH_FLAGS[f] || [0, f])[1])}</span>`).join(" ") },
    ], h.rows.filter(x => x.down >= 1e6 || x.flags.length || x.reset_dev + x.reset_srv >= 3).reverse(), { scroll: true, id: "dev-health", empty: "No downloads in this time." })}
    ${h.servers.length ? `<h2 style="margin-top:18px">Downloads by server${h.usual ? ` <span class="r dim">usual for it: ${fmtBps(h.usual.bps)}, ${fmtN(h.usual.resent_per_gb)} resends per GB</span>` : ""}</h2>` + table([
      { h: "Server", f: v => `<span class="mono">${esc(v.ip)}</span>${v.host ? ` <span class="dim">${esc(v.host)}</span>` : ""}${v.owner ? ` <span class="faint">${esc(v.owner)}</span>` : ""}` },
      { h: "Down", num: 1, s: v => v.down, f: v => fmtB(v.down) },
      { h: "Downloads", num: 1, f: v => fmtN(v.downloads) },
      { h: "Speed", num: 1, s: v => v.bps || 0, f: v => v.bps ? `<span class="${h.usual && v.bps < h.usual.bps / 2 ? "chip medium" : ""}">${fmtBps(v.bps)}</span>` : "—" },
      { h: "Resends per GB", num: 1, s: v => v.resent_per_gb, f: v => fmtN(v.resent_per_gb) }], h.servers, { id: "dev-health-srv" }) +
      `<p class="dim" style="font-size:12.5px">The same app can be sent from different servers on different nights (video sites pick a cache near you). One much slower than usual, while the Wi-Fi looks fine, is a problem on that route, not in your network.</p>` : ""}
    <p class="dim" style="font-size:12.5px">Cut off: downloads reset before either side closed them (by the device / by the server). Resent: data the servers sent again (at least; Zeek counts in steps of 10) / the device sent again. Speed: the middle download's average.${FEAT.unifi ? " Wi-Fi resent: the share of the access point's sends to it that went again; it counts (red, and the Wi-Fi flag) at 15% or more, and only when the access point sent it at least 1 MB in those 5 minutes. A signal of -75 dBm or weaker flags the Wi-Fi too." : ""}</p>
    ${h.events.length ? `<h2 style="margin-top:18px">Wi-Fi connections</h2>` + table([
      { h: "When", cls: "nowrap dim", f: e => tstr(e.t) }, { h: "What", f: ev },
      { h: "Signal", num: 1, f: e => e.signal != null ? `${esc(String(e.signal))} dBm` : "" },
      { h: "", cls: "dim", f: e => esc([BANDS[e.band] || e.band, e.channel ? "ch " + e.channel : ""].filter(Boolean).join(" ")) }], h.events.slice().reverse()) : ""}
    ${h.dns_failed.length ? `<h2 style="margin-top:18px">DNS lookups that failed or were blocked</h2>` + table([{ h: "Name", cls: "mono", f: r => esc(r[0]) }, { h: "Times", num: 1, f: r => fmtN(r[1]) }], h.dns_failed) : ""}`;
  stackChart($("#hchart"), h.rows, [["down", "var(--down)", "Download"]], { label: x => tshort(x.t), height: 140 });
}

function noteState(n) {  // "saved 2 h ago by admin" under a device's Notes
  return n ? `saved ${ago(n.updated)}${n.user ? " by " + esc(n.user) : ""}` : "no note";
}
const noteLine = text => text ? `<div class="dim" style="font-size:12.5px;margin-top:2px">Your note: ${esc(text)}</div>` : "";

async function pageDevice(mac) {
  const hours = +pref("hours", 24);
  main().innerHTML = loading();
  const tok = routeToken;
  const d = await api(`/api/device?mac=${encodeURIComponent(mac)}&hours=${hours}`);
  if (tok !== routeToken) return;
  d.ips = v4(d.ips);
  const ip = d.ips[0] || "";
  titleExtra = d.name || ip || mac;
  setTitle();
  const up = d.hourly.reduce((s, r) => s + r.up, 0), down = d.hourly.reduce((s, r) => s + r.down, 0), n = d.hourly.reduce((s, r) => s + r.n, 0);
  const now = Date.now() / 1000;
  main().innerHTML = `<div class="head"><a class="btn ghost" href="#/devices">← Devices</a><h1>${esc(d.name || ip || mac)}</h1>
    <span class="sub">${esc(d.net || "")}</span><div class="tools">${hoursSeg(hours, v => { setPref("hours", v); route(); })}
    <a class="btn" href="#/search?mac=${encodeURIComponent(mac)}&hours=${hours}">All connections</a>
    ${ip ? pcapLink({ ts: now - 600, end: now, a: ip }, "Last 10 min of packets") : ""}</div></div>
    <div class="grid g4">
      <div class="card"><div class="kv"><span class="k">IP</span><span class="mono">${esc(d.ips.join(", "))}</span><span class="k">MAC</span><span class="mono">${esc(mac)}</span>
        <span class="k">Vendor</span><span>${esc(d.vendor || "—")}</span><span class="k">DHCP name</span><span>${esc(d.dhcp[0]?.host_name || "—")}</span>
        ${FEAT.unifi ? `<span class="k">UniFi</span><span>${unifiChip(d.unifi)} ${d.unifi && d.unifi.known ? `<span class="dim">${esc([d.unifi.ip, d.unifi.network].filter(Boolean).join(" · "))}</span>` : ""}
          ${d.unifi && d.unifi.issues && d.unifi.issues.length ? `<div class="dim" style="font-size:12.5px">${d.unifi.issues.map(esc).join("<br>")}</div>` : ""}</span>` : ""}</div></div>
      <div class="card stat"><span class="l">Downloaded</span><span class="v">${fmtB(down)}</span><span class="s">last ${dur(hours * 3600)}</span></div>
      <div class="card stat"><span class="l">Uploaded</span><span class="v">${fmtB(up)}</span><span class="s">${fmtN(n)} connections</span></div>
      <div class="card stat"><span class="l">Alerts · findings</span><span class="v">${d.alerts.filter(a => a.rank <= 3).length} · ${d.findings.length}</span><span class="s">${d.countries.length} countries · ${d.dests.length} destinations</span></div>
    </div>
    <div class="card" style="margin-top:14px"><h2>Notes <span class="r dim" id="dnote-state">${noteState(d.note)}</span></h2>
      <textarea class="in" id="dnote" rows="3" maxlength="2000" style="width:100%;resize:vertical" placeholder="Anything worth knowing about this device: what it is, whose it is, what's normal for it. E.g. &quot;Motion camera: only uploads when it sees motion&quot;, &quot;offline on purpose&quot;.">${esc(d.note ? d.note.text : "")}</textarea>
      <div style="margin-top:6px;display:flex;gap:10px;align-items:center"><button class="btn sm" id="dnote-save">Save note</button><span class="dim" style="font-size:12.5px">Shown beside this device's alerts; Explain and the phone-alert check read it too.</span></div></div>
    <div class="card" style="margin-top:14px"><h2>Internet traffic by hour</h2><div id="dh"></div></div>
    <div class="card" style="margin-top:14px"><div class="tabs" id="tabs"></div><div id="tab"></div></div>`;
  $("#dnote-save").onclick = async () => {
    const b = $("#dnote-save"), text = $("#dnote").value.trim();
    b.disabled = true;
    try {
      await post("/api/device-note", { mac, note: text });
      $("#dnote-state").textContent = text ? "saved just now" : "no note";
      toast(text ? "Note saved." : "Note removed.");
    } catch (e) { failed("Couldn't save the note")(e); }
    b.disabled = false;
  };
  stackChart($("#dh"), d.hourly, [["down", "var(--down)", "Download"], ["up", "var(--up)", "Upload"]]);
  const tabs = {
    "Destinations": () => table([
      { h: "Destination", s: r => (r.dest || "").toLowerCase(), f: r => `<span class="flag">${flag(r.cc)}</span> <a href="#/search?mac=${encodeURIComponent(mac)}&q=${encodeURIComponent(r.dest)}&hours=${hours}">${esc(r.dest)}</a>${r.app && r.app !== "Other" ? ` <span class="chip">${esc(r.app)}</span>` : ""}` },
      { h: "Ports", cls: "mono dim", f: r => esc((r.ports || "").split(",").slice(0, 6).join(", ")) },
      { h: "Conns", num: 1, s: r => +r.n || 0, f: r => fmtN(r.n) },
      { h: "Download", num: 1, s: r => +r.down || 0, f: r => fmtB(r.down) },
      { h: "Upload", num: 1, s: r => +r.up || 0, f: r => fmtB(r.up) },
      { h: "Last", cls: "dim nowrap", s: r => +r.last || 0, f: r => ago(r.last) },
    ], d.dests, { scroll: true, id: "dev-dests" }),
    "Local network": () => `<h2 style="margin-top:4px">It connected to</h2>` + table([
      { h: "Device", f: r => who(r.name, r.peer) }, { h: "Ports", cls: "mono dim", f: r => esc((r.ports || "").split(",").slice(0, 8).join(", ")) },
      { h: "Conns", num: 1, f: r => fmtN(r.n) }, { h: "Bytes", num: 1, f: r => fmtB(r.b) }], d.local_peers) +
      `<h2 style="margin-top:18px">Connected to it</h2>` + table([
      { h: "From", f: r => who(r.name, r.peer) }, { h: "Port", cls: "mono", f: r => r.port }, { h: "Conns", num: 1, f: r => fmtN(r.n) }], d.inbound),
    "DNS lookups": () => table([
      { h: "Name", cls: "mono", s: r => (r.query || "").toLowerCase(), f: r => esc(r.query) }, { h: "Type", cls: "dim", f: r => esc(r.qtype || "") },
      { h: "Result", s: r => r.rcode || "", f: r => r.rcode === "NOERROR" ? `<span class="faint">ok</span>` : `<span class="chip ${r.rcode === "NXDOMAIN" ? "low" : ""}">${esc(r.rcode || "no answer")}</span>` },
      { h: "Times", num: 1, s: r => +r.n || 0, f: r => fmtN(r.n) }, { h: "Last", cls: "dim nowrap", s: r => +r.last || 0, f: r => ago(r.last) }], d.dns, { scroll: true, id: "dev-dns" }),
    "Apps": () => appBars(d.apps),
    "Still running": () => longTable(d.long_running, false),
    "Behaviour": () => `<div id="beh"></div>`,
    "Connection health": () => `<div id="hlth"></div>`,
    "Countries": () => bars(d.countries, { total: r => r.b, label: r => `<span class="flag">${flag(r.cc)}</span> ${esc(r.cc)}`, value: r => fmtB(r.b) + " · " + fmtN(r.n) + " conns" }),
    "Alerts": () => alertTable(d.alerts, true),
    "Fingerprints": () => `<h2 style="margin-top:4px">TLS client fingerprints (JA4)</h2><p class="dim" style="margin-top:0">Which software made the encrypted connections. A new fingerprint on a device that normally has one or two is worth a look.</p>` +
      table([{ h: "JA4", cls: "mono", f: r => esc(r.ja4) }, { h: "Used for", cls: "dim", f: r => esc(r.hosts) }, { h: "Conns", num: 1, f: r => fmtN(r.n) }], d.fingerprints) +
      `<h2 style="margin-top:18px">Web user agents (unencrypted HTTP)</h2>` + table([{ h: "User agent", cls: "mono", f: r => esc(r.ua) }, { h: "Times", num: 1, f: r => fmtN(r.n) }], d.user_agents),
    "Findings": () => table([{ h: "", f: f => sevChip(f.severity) }, { h: "What", f: f => `<b>${esc(f.title || f.kind.replace(/_/g, " "))}</b><div>${esc(f.detail)}</div>` }, { h: "When", cls: "dim nowrap", f: f => ago(f.last) }], d.findings, { empty: "No findings for this device" }),
  };
  const tabMap = new Map(Object.entries(tabs));  // a Map: a name from the URL can only pick one of the tabs above
  const show = k => {
    if (!tabMap.has(k)) k = "Destinations";
    const render = tabMap.get(k);
    if (typeof render !== "function") return;
    $("#tabs").innerHTML = [...tabMap.keys()].map(t => `<button class="${t === k ? "on" : ""}">${t}</button>`).join("");
    $$("#tabs button").forEach(b => b.onclick = () => show(b.textContent));
    $("#tab").innerHTML = render();
    if (k === "Behaviour") behaviourTab(mac, $("#beh")).catch(e => { $("#beh").innerHTML = `<div class="empty">${esc(e.message)}</div>`; });
    if (k === "Connection health") healthTab(mac, hours, $("#hlth")).catch(e => { $("#hlth").innerHTML = `<div class="empty">${esc(e.message)}</div>`; });
  };
  show(hashParams().get("tab") || "Destinations");
}

async function pageSearch() {
  const p = hashParams();
  const kind = p.get("t") === "dns" ? "dns" : "conns";  // goes into links on this page: only the two known values
  const q = p.get("q") || "", mac = p.get("mac") || "", hours = +(p.get("hours") || pref("hours", 24)) || 24;
  const ext = p.get("ext") === "1";
  main().innerHTML = `<div class="head"><h1>Search</h1><span class="sub">Connections and DNS lookups from Zeek (last 14 days)</span>
    <div class="tools">${seg("kind", [["conns", "Connections"], ["dns", "DNS lookups"]], kind, v => go("search", { t: v, q, mac, hours }))}</div></div>
    <form class="search" id="f"><input class="in" name="q" value="${esc(q)}" placeholder="${kind === "dns" ? "Domain name or IP…" : "IP, MAC, domain, port, or a Community ID…"}" autofocus>
      <select class="in" name="hours">${[[1, "Last hour"], [24, "Last 24 h"], [168, "Last 7 days"], [336, "Last 14 days"]].map(([v, l]) => `<option value="${v}" ${v === hours ? "selected" : ""}>${l}</option>`).join("")}</select>
      ${kind === "conns" ? `<label class="dim" style="align-self:center"><input type="checkbox" name="ext" ${ext ? "checked" : ""}> Internet only</label>` : ""}
      <button class="btn primary">Search</button>${mac ? `<span class="chip">device ${esc(mac)} <a href="#/search?t=${kind}&q=${encodeURIComponent(q)}&hours=${hours}">✕</a></span>` : ""}</form>
    <div class="card" id="out">${loading()}</div>`;
  $("#f").onsubmit = e => { e.preventDefault(); const f = e.target; go("search", { t: kind, q: f.q.value.trim(), mac, hours: f.hours.value, ext: f.ext?.checked ? 1 : "" }); };
  const tok = routeToken;
  if (kind === "dns") {
    const r = await api(`/api/dns?hours=${hours}&q=${encodeURIComponent(q)}&limit=500`);
    if (tok !== routeToken) return;
    $("#out").innerHTML = table([
      { h: "Time", cls: "nowrap dim", f: r => tstr(r.ts) }, { h: "Device", f: r => who(r.orig_name, r.orig_h) },
      { h: "Name", cls: "mono", f: r => esc(r.query) }, { h: "Type", cls: "dim", f: r => esc(r.qtype || "") },
      { h: "Result", f: r => r.rcode === "NOERROR" ? `<span class="mono dim trunc" title="${esc(r.answers)}">${esc(r.answers || "")}</span>` : `<span class="chip">${esc(r.rcode || "no answer")}</span>` },
    ], r.dns, { scroll: true });
    return;
  }
  const r = await api(`/api/conns?hours=${hours}&q=${encodeURIComponent(q)}&mac=${encodeURIComponent(mac)}&external=${ext ? 1 : 0}&limit=500`);
  if (tok !== routeToken) return;
  $("#out").innerHTML = connTable(r.conns, true, "search");
}

function connTable(rows, scroll, id) {
  return table([
    { h: "Time", cls: "nowrap dim", s: r => +r.ts || 0, f: r => tstr(r.ts) },
    { h: "From", s: r => (r.orig_name || r.orig_h || "").toLowerCase(), f: r => r.orig_mac ? devLink(r.orig_mac, r.orig_name || r.orig_h) + (r.orig_name ? ` <span class="faint mono">${esc(r.orig_h)}</span>` : "") : `<span class="mono">${esc(r.orig_h)}</span>` },
    { h: "To", s: r => (r.host || r.resp_name || r.resp_h || "").toLowerCase(), f: r => `<span class="flag">${flag(r.cc)}</span> ${r.host ? esc(r.host) + ` <span class="faint mono">${esc(r.resp_h)}</span>` : who(r.resp_name, r.resp_h)}<span class="faint mono">:${r.resp_p}</span>` },
    { h: "Proto", cls: "dim", s: r => r.service || r.proto || "", f: r => esc((r.service || r.proto || "") + (r.vlan ? " · vlan " + r.vlan : "")) },
    { h: "Sent", num: 1, s: r => +r.orig_bytes || 0, f: r => fmtB(r.orig_bytes) },
    { h: "Received", num: 1, s: r => +r.resp_bytes || 0, f: r => fmtB(r.resp_bytes) },
    { h: "Length", num: 1, s: r => +r.duration || 0, f: r => r.duration ? dur(r.duration) : "" },
    { h: "State", cls: "mono dim", f: r => `<span title="${esc(r.history || "")}">${esc(r.state || "")}</span>` },
    { h: "", f: r => pcapLink({ ts: r.ts, dur: r.duration || 0, a: r.orig_h, b: r.resp_h, ap: r.orig_p, bp: r.resp_p }) },
  ], rows, { scroll, id });
}

async function pageLive() {
  main().innerHTML = `<div class="head"><h1>Live</h1><span class="sub">Connections as Zeek finishes them, newest first</span>
    <div class="tools"><input class="in" id="flt" placeholder="Filter…" style="width:220px"><button class="btn" id="pause">Pause</button></div></div>
    <div class="card"><h2>Traffic on the mirror <span class="r dim" id="livenow"></span></h2><div id="live"></div></div>
    <div class="card" style="margin-top:14px" id="out">${loading()}</div>`;
  let since = Date.now() / 1000 - 120, rows = [], paused = false, filter = "";
  const tok = routeToken;
  $("#pause").onclick = e => { paused = !paused; e.target.textContent = paused ? "Resume" : "Pause"; };
  $("#flt").oninput = e => { filter = e.target.value.toLowerCase(); draw(); };
  const draw = () => {
    const shown = rows.filter(r => !filter || [r.orig_name, r.orig_h, r.resp_h, r.host, r.resp_p, r.service, r.cc].join(" ").toLowerCase().includes(filter));
    $("#out").innerHTML = connTable(shown.slice(0, 300), false);
  };
  const tick = async () => {
    if (paused) return;
    const r = await api(`/api/conns?since=${since}&limit=300`);
    if (tok !== routeToken) return;
    if (r.conns.length) {
      since = Math.max(since, ...r.conns.map(c => c.ts));
      const seen = new Set(rows.map(x => x.uid));
      rows = r.conns.filter(c => !seen.has(c.uid)).concat(rows).slice(0, 600);
    }
    draw();
  };
  const rates = async () => {
    const r = await api("/api/rates?window=900");
    if (tok !== routeToken) return;
    lineChart($("#live"), r.points.map(p => [p[0], p[1]]), { fmt: fmtBps, height: 150, id: "lv" });
    const last = r.points[r.points.length - 1];
    if (last) $("#livenow").textContent = fmtBps(last[1]) + " · " + fmtN(last[2]) + " packets/s";
  };
  tick(); rates();
  every(4000, tick); every(5000, rates);
}

function md(text) {
  const lines = text.split("\n");
  let html = "", inList = false, inTable = false;
  const inline = s => esc(s).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`(.+?)`/g, "<code>$1</code>");
  for (const l of lines) {
    if (/^\|/.test(l)) {
      if (/^\|[-| ]+\|$/.test(l)) continue;
      if (!inTable) { html += "<table>"; inTable = true; }
      html += "<tr>" + l.split("|").slice(1, -1).map(c => `<td>${inline(c.trim())}</td>`).join("") + "</tr>";
      continue;
    } else if (inTable) { html += "</table>"; inTable = false; }
    if (/^- /.test(l)) { if (!inList) { html += "<ul>"; inList = true; } html += `<li>${inline(l.slice(2))}</li>`; continue; }
    if (inList) { html += "</ul>"; inList = false; }
    const h = l.match(/^(#+) (.*)/);
    if (h) html += `<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`;
    else if (l.trim()) html += `<p>${inline(l)}</p>`;
  }
  return html + (inList ? "</ul>" : "") + (inTable ? "</table>" : "");
}

async function pageReports() {
  const p = hashParams();
  main().innerHTML = `<div class="head"><h1>Reports</h1><span class="sub">Daily summaries, written at 6:30 AM</span></div>
    <div class="grid" style="grid-template-columns:200px 1fr"><div class="card" id="days">${loading()}</div><div class="card md" id="rep"></div></div>`;
  const tok = routeToken;
  const r = await api("/api/reports");
  if (tok !== routeToken) return;
  if (!r.days.length) { $("#days").innerHTML = `<div class="empty">The first report is written at 6:30 AM.</div>`; return; }
  const day = p.get("day") || r.days[0];
  $("#days").innerHTML = r.days.map(d => `<div><a href="#/reports?day=${d}" style="${d === day ? "font-weight:700" : ""}">${d}</a></div>`).join("");
  const rep = await api("/api/reports?day=" + day);
  if (tok !== routeToken) return;
  $("#rep").innerHTML = md(rep.text);
}

async function pageEvidence() {
  main().innerHTML = `<div class="head"><h1>Evidence</h1><span class="sub">The packets of each detection, saved apart from the rolling recordings</span></div>
    <div class="card" id="evsum">${loading()}</div><div class="card" style="margin-top:14px"><div id="evlist"></div></div>`;
  const tok = routeToken;
  const r = await api("/api/evidence");
  if (tok !== routeToken) return;
  const j = r.job || {};
  $("#evsum").innerHTML = `<div class="grid g3">
      <div class="stat"><span class="l">Saved</span><span class="v">${fmtN(r.count)}</span><span class="s">${r.pinned ? `${r.pinned} kept for good` : "none pinned"}</span></div>
      <div class="stat"><span class="l">Space</span><span class="v">${fmtB(r.bytes)}</span><span class="s">of ${fmtB(r.cap)}; the oldest go first</span></div>
      <div class="stat"><span class="l">Kept</span><span class="v">${r.keep_days} days</span><span class="s">${j.last_run ? "checked " + ago(j.last_run) : "not run yet"}${j.waiting ? ` · ${j.waiting} waiting` : ""}</span></div></div>
    <p class="dim" style="margin:12px 0 0">Every medium or high detection gets a file: the flagged connection whole, and the device's other connections
      (the first 100 packets of each, 512 bytes apiece) from 5 minutes before to 5 minutes after. Hourly findings take the hour before them.
      It appears 5-15 minutes after the detection, once the recording has closed that stretch. <b>Keep</b> holds a file past ${r.keep_days} days and the cap.
      Files open in Wireshark.${j.error ? ` <span style="color:#ff8a82">Last run: ${esc(j.error)}</span>` : ""}${j.note ? ` <span class="faint">${esc(j.note)}</span>` : ""}</p>`;
  const pk = m => m.packets || {};
  $("#evlist").innerHTML = r.items.length ? table([
    { h: "When", cls: "nowrap dim", f: m => `<span title="${tstr(m.ts)}">${tstr(m.ts)}</span>` },
    { h: "What", f: m => `${sevChip(m.severity)} <b>${esc(m.title)}</b><div class="dim trunc" style="max-width:360px" title="${esc(m.detail)}">${esc(m.detail)}</div>`
        + (m.notes && m.notes.length ? `<div class="faint trunc" style="font-size:12px;max-width:360px" title="${esc(m.notes.join(" · "))}">${m.notes.map(esc).join(" · ")}</div>` : "")
        + `<div class="nowrap" style="margin-top:5px">${m.pcap ? `<a class="btn sm" href="/api/evidencefile?id=${encodeURIComponent(m.id)}" download title="Open in Wireshark">Download</a> ` : ""}`
        + (m.pinned ? `<button class="btn sm ghost" data-unpin="${esc(m.id)}" title="Let it go after ${r.keep_days} days like the rest">Kept ✓</button>`
                    : `<button class="btn sm ghost" data-pin="${esc(m.id)}" title="Keep this file past ${r.keep_days} days and the size cap">Keep</button>`) + `</div>` },
    { h: "Device", f: m => `${who(m.dev_name, m.dev)}${m.peer ? `<div class="faint">↔ ${who(m.peer_name, m.peer)}</div>` : ""}` },
    { h: "Packets", num: 1, cls: "nowrap", f: m => m.pcap ? `${fmtN(pk(m).flagged || 0)} flagged<div class="faint">+ ${fmtN(pk(m).context || 0)} other · ${fmtB(m.bytes)}</div>` : `<span class="faint">none</span>` },
    { h: "Claude", f: m => m.verdict ? `<span class="chip ${VERDICT_CLS[m.verdict] || ""}">${esc(m.verdict)}</span>` : `<span class="faint">—</span>` },
  ], r.items, { scroll: true })
    : `<div class="allgood">Nothing saved yet: the first file appears 5-15 minutes after a medium or high detection.</div>`;
  $$("button[data-pin]").forEach(b => b.onclick = async () => { await post("/api/evidence/pin", { id: b.dataset.pin, keep: true }).catch(failed("Couldn't keep the file")); route(); });
  $$("button[data-unpin]").forEach(b => b.onclick = async () => { await post("/api/evidence/pin", { id: b.dataset.unpin, keep: false }).catch(failed("Couldn't change that")); route(); });
}

async function pageCapture() {
  main().innerHTML = `<div class="head"><h1>Capture</h1><span class="sub">Every packet for the last day or so, and the start of every connection for weeks</span></div>
    <div class="grid g2"><div class="card" id="sum">${loading()}</div>
    <div class="card"><h2>Get packets</h2><form id="x" class="grid" style="gap:10px">
      <div class="grid g2"><input class="in" name="a" placeholder="IP address (required)" required><input class="in" name="b" placeholder="Second IP (optional)"></div>
      <div class="grid g2"><input class="in" name="port" placeholder="Port (optional)"><input class="in" name="from" type="datetime-local" required></div>
      <div class="grid g2"><select class="in" name="mins">${[5, 10, 30, 60, 180].map(m => `<option value="${m}">${m} minutes</option>`).join("")}</select><button class="btn primary">Download .pcap</button></div>
      <div class="dim" style="font-size:12.5px">Opens in Wireshark. Large windows on a busy device can take a minute.</div></form></div></div>
    <div class="card" style="margin-top:14px"><h2>Files</h2><div id="files"></div></div>`;
  const d = new Date(Date.now() - 15 * 60000);
  $("#x").from.value = new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  $("#x").onsubmit = e => {
    e.preventDefault();
    const f = e.target, ts = new Date(f.from.value).getTime() / 1000;
    const q = new URLSearchParams({ ts, end: ts + 60 * f.mins.value, a: f.a.value.trim() });
    if (f.b.value.trim()) q.set("b", f.b.value.trim());
    if (f.port.value.trim()) q.set("bp", f.port.value.trim());
    location.href = "/api/pcap?" + q;
  };
  const tok = routeToken;
  const r = await api("/api/capture");
  if (tok !== routeToken) return;
  const h = r.health;
  $("#sum").innerHTML = `<h2>What's kept</h2><div class="grid g2">
    <div class="stat"><span class="l">Every packet</span><span class="v">${h.oldest ? dur(Date.now() / 1000 - h.oldest) : "—"}</span><span class="s">${fmtB(h.bytes)} of ${fmtB(h.budget)} · since ${tstr(h.oldest)}</span></div>
    <div class="stat"><span class="l">Start of every connection</span><span class="v">${h.starts_oldest ? dur(Date.now() / 1000 - h.starts_oldest) : "—"}</span><span class="s">${fmtB(h.starts_bytes)} of ${fmtB(h.starts_budget)} · first 1 MB, TLS handshakes</span></div></div>
    <p class="dim" style="margin-bottom:0">Downloads here use every packet when the time is still in the full recording, then a detection's saved <a href="#/evidence">evidence</a> (${fmtN(h.evidence || 0)} saved, ${fmtB(h.evidence_bytes || 0)}), then the connection starts. Zeek's connection logs go back 120 days.</p>`;
  $("#files").innerHTML = table([
    { h: "File", cls: "mono", f: f => esc(f.name) }, { h: "Type", f: f => f.kind === "ring" ? "every packet" : f.kind === "evidence" ? `<span class="chip ok">evidence</span>` : `<span class="chip">connection starts</span>` },
    { h: "From", cls: "nowrap dim", f: f => tstr(f.start) }, { h: "To", cls: "nowrap dim", f: f => tstr(f.end) },
    { h: "Size", num: 1, f: f => fmtB(f.size) }, { h: "", f: f => `<a class="btn sm" href="/api/pcapfile?name=${encodeURIComponent(f.name)}" download>Download</a>` },
  ], r.files, { scroll: true });
}

async function pageStatus() {
  main().innerHTML = `<div class="head"><h1>Status</h1><span class="sub">The sensor itself</span></div><div id="out">${loading()}</div>`;
  const tok = routeToken;
  const s = await api("/api/status");
  if (tok !== routeToken) return;
  const host = location.hostname;
  $("#out").innerHTML = `<div class="tiles">${healthTiles(s)}</div>
    <div class="grid g3" style="margin-top:14px">
      <div class="card"><h2>Services</h2>${table([{ h: "Service", f: r => esc(r[0]) }, { h: "State", f: r => `<span class="chip ${r[1] === "active" ? "ok" : r[1] === "inactive" ? "" : "high"}">${esc(r[1])}</span>` }], Object.entries(s.services))}</div>
      <div class="card"><h2>Scheduled jobs</h2>${table([{ h: "Job", f: r => esc({ "suricata-update.timer": "Rule update", "ids-intel-update.timer": "Threat intel", "ids-analyze.timer": "Behaviour analysis", "ids-report.timer": "Daily report", "pcap-prune.timer": "Capture trim", "ids-evidence.timer": "Evidence store" }[r[0]] || r[0]) },
        { h: "Last", cls: "dim nowrap", f: r => r[1].last ? ago(r[1].last) : "not yet" }, { h: "Next", cls: "dim nowrap", f: r => r[1].next ? ago(r[1].next) : "" }], Object.entries(s.timers))}</div>
      <div class="card"><h2>Stored here (14 days)</h2>${table([{ h: "", f: r => esc(r[0]) }, { h: "Rows", num: 1, f: r => fmtN(r[1]) }], Object.entries(s.counts))}
        <h2 style="margin-top:16px">Sizes</h2>${table([{ h: "", f: r => esc(r[0]) }, { h: "Size", num: 1, f: r => fmtB(r[1]) }], Object.entries(s.sizes || {}))}
        <h2 style="margin-top:16px">Learning model</h2><div class="dim">${s.model && s.model.devices ? `${s.model.devices} devices profiled · ${s.model.ready} with a baseline (${s.model.need}+ active hours) · ${s.model.forest} with the Isolation Forest (${s.model.need_forest}+)` : "Starts with the first full hour of logs."}</div>
        <h2 style="margin-top:16px">Phone alerts</h2><div class="dim">${FEAT.notify && s.notify && s.notify.configured ? `On, through ntfy${s.notify.last_sent ? ` · last sent ${ago(s.notify.last_sent)}` : ""}${s.notify.error ? ` · <span style="color:#ff8a82">${esc(s.notify.error)}</span>` : ""}` : FEAT.notify ? "Off until a topic is set: sudo ids-notify-setup" : "Off: NOTIFY=no in site.env."}</div>
</div>
    </div>
    ${accuracyCard(s.accuracy)}
    ${outcomesCard(s.outcomes)}
    <div class="card" style="margin-top:14px"><h2>Sensor events <span class="r dim">the watchdog, every 5 minutes · last 7 days · short spikes are notes, lasting problems alert your phone</span></h2>${table([
      { h: "When", cls: "dim nowrap", f: r => tstr(r.last) + (r.n > 1 && r.first < r.last - 60 ? `<div class="faint">first ${tstr(r.first)}</div>` : "") },
      { h: "", f: r => r.kind === "sensor_ok" ? `<span class="chip ok">back to normal</span>` : r.severity === "info" ? `<span class="chip">note</span>` : `<span class="chip ${esc(r.severity)}">problem</span>` },
      { h: "What", f: r => esc(r.detail) },
    ], s.sensor_events, { scroll: true, empty: "Nothing: the sensor has been fine." })}</div>
    <div class="card" style="margin-top:14px"><h2>Zeek notices</h2>${table([{ h: "Time", cls: "dim nowrap", f: r => tstr(r.ts) }, { h: "Notice", cls: "mono", f: r => esc(r.note) }, { h: "Message", f: r => esc(r.msg) }, { h: "From → to", cls: "mono dim", f: r => esc((r.src || "") + " → " + (r.dst || "")) }], s.notices, { scroll: true, empty: "No notices" })}</div>
    <div class="card" style="margin-top:14px"><h2>Threat-intel matches</h2>${table([{ h: "Time", cls: "dim nowrap", f: r => tstr(r.ts) }, { h: "Device", cls: "mono", f: r => esc(r.orig_h) }, { h: "Matched", cls: "mono", f: r => esc(r.indicator) }, { h: "Where", cls: "dim", f: r => esc(r.seen_where) }, { h: "List", f: r => esc(r.sources) }], s.intel_hits, { empty: "No matches. Good." })}</div>
    <div class="card" style="margin-top:14px"><h2>Muted alerts</h2>${table([{ h: "Signature", f: r => esc(r.signature) }, { h: "Muted", cls: "dim", f: r => ago(r.ts) }, { h: "", f: r => `<button class="btn sm" data-unmute="${r.sig_id}">Unmute</button>` }], s.muted, { empty: "None muted" })}</div>`;
  $$("button[data-unmute]").forEach(b => b.onclick = async () => { await post("/api/mute", { sig_id: +b.dataset.unmute, undo: true }).catch(failed("Couldn't unmute it")); route(); });
}

/* ---------- Help: the console explained, in the console */
async function pageHelp() {
  main().innerHTML = `<div class="head"><h1>Help</h1><span class="sub">What you're looking at, and what to do about it</span></div>${loading()}`;
  const tok = routeToken;
  const hp = await api("/api/help").catch(() => ({}));
  if (tok !== routeToken) return;
  const testName = hp.test_domain ? `ids-pi-test-${Math.random().toString(36).slice(2, 7)}.${hp.test_domain}` : "";
  const docs = FEAT.docs || "https://github.com/jamesccupps/IDS-Pi/blob/main/docs";
  const link = (page, text) => `<a href="${esc(docs)}/${page}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  main().innerHTML = `<div class="head"><h1>Help</h1><span class="sub">What you're looking at, and what to do about it</span></div>
  <div class="grid g2">
    <div class="card help"><h2>What this sensor does</h2>
      <p>It watches a copy (mirror) of everything that crosses the link between your router and your main switch. It
      never sends anything on that port, so devices can't see it there.</p>
      <ul><li><b>Suricata</b> matches the traffic against about 65,000 known-bad patterns: the <a href="#/alerts">Alerts</a>.</li>
      <li><b>Zeek</b> logs every connection, DNS lookup and TLS handshake: <a href="#/search">Search</a>, <a href="#/devices">Devices</a>, <a href="#/insights">Insights</a>.</li>
      <li>Every hour a <b>behaviour analysis</b> and a <b>learning model</b> look for what signatures miss: new devices, scans, big uploads, check-ins on a timer, devices acting unlike themselves: the <a href="#/findings">Findings</a>.</li>
      <li>Every 5 minutes it checks for a device's <b>first use</b> of a remote-control program, a tunnel, or a bot, paste or file-drop service: what a scam caller, an intruder or a password stealer uses, and no threat list calls bad.</li>
      <li>It keeps <b>every packet</b> for a few days and each detection's packets for 90 days: <a href="#/evidence">Evidence</a>, <a href="#/capture">Capture</a>.</li></ul></div>
    <div class="card help"><h2>When something needs attention</h2>
      <ol><li>Read the item on the <a href="#/overview">Overview</a>: which device, talking to what.</li>
      <li>${FEAT.explain ? "Press <b>Explain</b>: it looks up the addresses and says what this most likely is." : "Look the addresses up (who owns them, what the device is)."}</li>
      <li>Open the device: what else did it do around that time? <b>Packets</b> buttons give you a capture for Wireshark.</li>
      <li>Then decide:
        <ul><li><b>Acknowledge</b>: seen it; it comes back if it happens again.</li>
        <li><b>Snooze</b>: hide it for an hour or a day, even if it repeats.</li>
        <li><b>It's normal</b>: never alert about this again (a rule you can remove in <a href="#/settings">Settings</a>). On <b>Unusual behaviour</b> it means "this much is normal for this device": up to twice as much stays quiet, more still alerts. Motion cameras, doorbells and their hubs (a sync module or base station) are judged against their own past clips, not the time of day.</li>
        <li>Really suspicious? Unplug the device or block it on your router, and keep its evidence (<b>Keep</b> on the Evidence page).</li></ul></li>
      <li><b>"Remote-control program in use"</b> while someone is on the phone with "support", "the bank" or "Microsoft": that is the scam. Hang up, close the program, and take the computer off the network. If you or someone you know set the program up, press <b>It's normal</b>.</li></ol></div>
    <div class="card help"><h2>How serious is it?</h2>
      <ul><li>${sevChip("high")} worth a look now: known malware patterns, threat-list matches, malicious domains, scans, the decoy touched, connections from the internet that got in.</li>
      <li>${sevChip("medium")} worth a look today: new devices, unusual behaviour, IoT devices reaching into your LAN, big uploads, a first use of a remote-control program or tunnel.</li>
      <li>${sevChip("low")} and ${sevChip("info")} for the record: shown here, never sent to your phone.</li></ul>
      <p class="dim">The number on Overview in the menu, and at the start of the browser tab's title, is how many high items are still waiting (medium ones when there are no high ones).</p>
      <p class="dim">The first days bring more alerts than usual while it learns your network. Most will be normal for your home: mark them so, and the rest stand out.</p></div>
    <div class="card help"><h2>What it can't see</h2>
      <p>Two devices on the <b>same network and the same switch</b> talking to each other never cross the mirrored link,
      so that traffic is invisible here. It also can't see inside encrypted connections: it sees who talked to whom,
      when, how much, and the names they asked for. Devices using DNS-over-HTTPS hide their lookups; <a href="#/insights">Insights</a> lists them.</p></div>
    <div class="card help"><h2>Try it: safe tests</h2>
      <p>Run these from a computer on your network. Each is harmless, and each shows a different part working.</p>
      <ol>${FEAT.decoy && hp.sensor_ip ? `<li><b>The decoy.</b> Open <code>http://${esc(hp.sensor_ip)}:8080</code> in a browser. Within a minute or two: a ${sevChip("high")} item "Something touched the decoy"${FEAT.notify ? " and a phone alert" : ""}. Acknowledge it afterwards.</li>` : ""}
        <li><b>A known attack pattern.</b> In a terminal:<div class="pre">curl http://httpbin.org/base64/dWlkPTAocm9vdCkgZ2lkPTAocm9vdCkgZ3JvdXBzPTAocm9vdCk=</div>
          <a href="#/alerts?sev=0">Alerts → All</a> shows "GPL ATTACK_RESPONSE id check returned root". It's rated informational, so it stays off your phone. A router with its own intrusion prevention may block that site for a while afterwards.</li>
        <li><b>A known-bad domain.</b> ${testName ? `Look up a made-up name under a domain that's on the bad-domain list today. Nothing is contacted; only the question is asked:<div class="pre">nslookup ${esc(testName)}</div>
          Within a minute or two: a ${sevChip("high")} item "Lookup of a known-bad domain" in Needs attention${FEAT.notify ? ", and a phone alert" : ""}. Acknowledge it afterwards. The same name counts once an hour; reload this page for a new one.`
          : `The bad-domain list isn't loaded yet (Threat intel on <a href="#/status">Status</a>), so this test has to wait.`}</li>
        <li><b>A place stolen data goes.</b> Telegram's bot address is used by scripts and by password-stealing malware, never by people. Ask it for nothing:<div class="pre">curl -s -o NUL https://api.telegram.org/</div>
          (On a Mac or Linux, <code>-o /dev/null</code>.) Within about 7 minutes: a ${sevChip("medium")} item "Bot, paste or file-drop service used"${FEAT.notify ? " and a phone alert" : ""}. Acknowledge it afterwards. It counts once per device: the same computer is quiet for 30 days after, and <a href="#/insights">Insights</a> lists it under "Remote control, tunnels and drop services". In the sensor's first 3 days it is a ${sevChip("low")} note instead: it is still learning what your devices already use.</li>
      </ol>
      <p class="dim">A device that sends its lookups encrypted to an outside DNS service (private DNS, DNS-over-HTTPS) won't trigger the third test: the sensor can't see those questions.</p></div>
    <div class="card help"><h2>The pages</h2>
      <dl class="kvlist">
        <dt>Overview</dt><dd>health, live traffic, what needs attention, busiest devices and destinations</dd>
        <dt>Alerts</dt><dd>signature matches grouped by rule; <b>Why?</b> shows the rule and the packet</dd>
        <dt>Findings</dt><dd>what the behaviour analysis and the learning model noticed; filter by device or any word</dd>
        <dt>Devices</dt><dd>everything that talked through the link; click a heading to sort, a device for its whole story</dd>
        <dt>Insights</dt><dd>DNS, outside DNS servers, remote-control tools, tunnels and drop services each device has used, services on your network, software versions, certificates</dd>
        <dt>Search</dt><dd>any connection or DNS lookup in the last 14 days</dd>
        <dt>Live</dt><dd>connections as they finish</dd>
        <dt>Reports</dt><dd>the daily report at 6:30 AM</dd>
        <dt>Evidence</dt><dd>the saved packets of each detection</dd>
        <dt>Capture</dt><dd>the packet stores and their files</dd>
        <dt>Status</dt><dd>the sensor itself: services, jobs, sensor problems, and the daily accuracy checks (what it reports, compared with other sources)</dd>
        <dt>Settings</dt><dd>Explain with Claude, and what you marked as normal</dd>
      </dl></div>
    <div class="card help"><h2>On the Pi</h2>
      <dl class="kvlist">
        <dt><code>sudo ids-pi doctor</code></dt><dd>checks everything and says how to fix what isn't right</dd>
        <dt><code>ids-pi status</code></dt><dd>a short summary</dd>
        <dt><code>sudo ids-pi setup</code></dt><dd>change any setting (networks, phone alerts, extras)</dd>
        <dt><code>sudo ids-pi update</code></dt><dd>install the latest release; settings and data stay</dd>
        <dt><code>sudo ids-pi passwd</code></dt><dd>the console password</dd>
        <dt><code>sudo ids-pi alerts</code></dt><dd>phone alerts through ntfy</dd>
        <dt><code>sudo ids-pi health NAME</code></dt><dd>a device's downloads beside its Wi-Fi, every 5 minutes (its page's Connection health tab)</dd>
        <dt><code>sudo ids-pi notes</code></dt><dd>the notes you wrote on device pages (Notes, under a device's details)</dd>
        <dt><code>sudo ids-pi accuracy</code></dt><dd>the accuracy checks: what the sensor reports, against other sources (also on Status, daily)</dd>
      </dl></div>
    <div class="card help span2"><h2>More help</h2>
      <p>${link("getting-started.md", "Getting started")} · ${link("mirror-port.md", "Setting up the mirror port")} ·
      ${link("console.md", "The console, page by page")} · ${link("alerts.md", "Phone alerts")} ·
      ${link("troubleshooting.md", "Troubleshooting and FAQ")} · ${link("configuration.md", "Every setting")} ·
      <a href="https://github.com/${esc(FEAT.repo || "jamesccupps/IDS-Pi")}/issues" target="_blank" rel="noopener noreferrer">Report a problem</a></p>
      <p class="faint">IDS-Pi ${esc(FEAT.version || "")}${FEAT.latest ? ` · version ${esc(FEAT.latest)} is out: <code>sudo ids-pi update</code>` : ""}</p></div>
  </div>`;
}

/* How each kind of alert turned out: false alarms, real, acknowledged, untouched (last 30 days) */
function outcomesCard(o) {
  if (!o || !o.types || !o.types.length) return "";
  const pct = r => r == null ? `<span class="faint">—</span>` : `${Math.round(r * 100)}%`;
  const t = o.total;
  return `<div class="card" style="margin-top:14px"><h2>How alerts turned out <span class="r dim">last ${o.days} days · ${fmtN(t.n)} alerts · ${t.rate == null ? "no verdicts yet" : pct(t.rate) + " of the judged problem alerts were false alarms"}</span></h2>
    <div class="dim" style="margin-bottom:8px">A <b>false alarm</b> is one you marked <b>It's normal</b>, or that Explain (or the phone-alert check) called Harmless or Probably harmless. <b>Real</b> is one you blocked a device over, or that Explain called Worth a look or Concerning; <b>Ack'd</b> means acknowledged without a verdict. A type where half or more of 3+ judged alerts were false alarms is marked <b>noisy</b>: that check needs fixing, not you. Alerts <b>for your information</b> (a new device, a sign-in, new software or places) report something that did happen; "harmless" is their usual answer, so they're never called noisy.</div>
    ${table([
      { h: "Alert type", s: x => x.title.toLowerCase(), f: x => `<b>${esc(x.title)}</b>${x.noisy ? ' <span class="chip medium">noisy</span>' : ""}${x.awareness ? ' <span class="chip">for your information</span>' : ""}${x.false_examples && x.false_examples.length ? `<div class="faint trunc" style="font-size:12px;max-width:280px" title="${esc(x.false_examples.join("\n"))}">e.g. ${esc(x.false_examples[0])}</div>` : ""}` },
      { h: "Alerts", num: 1, s: x => x.n, f: x => fmtN(x.n) },
      { h: "False", num: 1, s: x => x.false, f: x => x.false ? `<span title="${esc(Object.entries(x.by).filter(([k]) => !/worth|concern|blocked/.test(k)).map(([k, v]) => `${k}: ${v}`).join(", "))}">${fmtN(x.false)}</span>` : `<span class="faint">0</span>` },
      { h: "Real", num: 1, s: x => x.real, f: x => x.real ? `<span title="${esc(Object.entries(x.by).filter(([k]) => /worth|concern|blocked/.test(k)).map(([k, v]) => `${k}: ${v}`).join(", "))}">${fmtN(x.real)}</span>` : `<span class="faint">0</span>` },
      { h: "False %", num: 1, s: x => x.rate == null ? -1 : x.rate, f: x => pct(x.rate) },
      { h: "Ack'd", num: 1, s: x => x.acked, f: x => x.acked ? fmtN(x.acked) : `<span class="faint">0</span>` },
      { h: "Untouched", num: 1, s: x => x.open, f: x => x.open ? fmtN(x.open) : `<span class="faint">0</span>` },
    ], o.types, { scroll: true, id: "outcomes" })}</div>`;
}

/* What the sensor reports, against other sources (ids-analyze's daily accuracy checks) */
function accuracyCard(a) {
  const head = `<h2>Accuracy checks <span class="r dim">${a ? `once a day with the report · last ${ago(a.ts)}` : "once a day with the report"}</span></h2>`;
  if (!a) return `<div class="card" style="margin-top:14px">${head}<div class="dim">The first checks run with the next daily report (6:30).</div></div>`;
  const chip = k => !k.checked ? `<span class="chip">nothing to check</span>`
    : !k.differ ? `<span class="chip ok">all agree</span>`
    : `<span class="chip ${/^none/.test(k.expect) ? "medium" : ""}">${fmtN(k.differ)} disagree</span>`;
  return `<div class="card" style="margin-top:14px">${head}
    <div class="dim" style="margin-bottom:8px">Each check puts something this sensor reports beside a second source over the last 24 hours and counts where they disagree.</div>
    ${table([
      { h: "Check", f: k => `<b>${esc(k.title)}</b><div class="dim" style="font-size:12.5px;max-width:640px">${esc(k.what)}</div>`
        + (k.detail ? `<div class="faint" style="font-size:12px;max-width:640px">${esc(k.detail)}</div>` : "")
        + (k.examples && k.examples.length ? `<div class="faint mono" style="font-size:11.5px;margin-top:3px;word-break:break-word;max-width:640px">e.g. ${k.examples.slice(0, 3).map(esc).join(" · ")}</div>` : "") },
      { h: "Result", f: k => `${chip(k)}<div class="faint" style="font-size:12px;margin-top:3px">${fmtN(k.differ)} of ${fmtN(k.checked)}${k.checked ? ` (${(100 * k.differ / k.checked).toFixed(1)}%)` : ""}<br>expected ${esc(k.expect)}</div>` },
    ], a.checks || [])}
    ${(a.not_checked || []).map(x => `<div class="faint" style="margin-top:6px;font-size:12.5px">Not checked here: ${esc(x)}</div>`).join("")}</div>`;
}

/* ---------- router */
let attCount = 0, titleExtra = "";   // the menu badge's number; the open device's name
function setTitle() {
  const p = curPage();
  document.title = (attCount ? `(${attCount}) ` : "") + (titleExtra || PAGE_NAMES[p] || "Overview") + " · " + (FEAT.sensor || "ids-pi");
}
function go(page, params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) if (v !== "" && v !== undefined && v !== null) q.set(k, v);
  const h = "#/" + page + (q.toString() ? "?" + q : "");
  if (location.hash === h) route(); else location.hash = h;
}

async function route() {
  timers.forEach(clearInterval);
  timers = [];
  hideTip();
  routeToken++;
  attSeen = null;  // the next poll records what this page shows
  const h = location.hash.replace(/^#\/?/, "").split("?")[0];
  const [page, arg] = h.split("/");
  if (page !== "findings") fFilter = "";
  titleExtra = "";
  setTitle();
  if (h !== route.last) { scrollTo(0, 0); route.last = h; }
  renderNav(page === "device" ? "devices" : page || "overview");
  const pages = { overview: pageOverview, alerts: pageAlerts, findings: pageFindings, devices: pageDevices, insights: pageInsights, search: pageSearch, live: pageLive, reports: pageReports, evidence: pageEvidence, capture: pageCapture, status: pageStatus, settings: pageSettings, help: pageHelp };
  try {
    if (page === "device") await pageDevice(decodeURIComponent(arg || ""));
    else await (pages[page] || pageOverview)();
  } catch (e) {
    if (e.message !== "login") main().innerHTML += `<div class="card" style="margin-top:14px;color:#ff8a82">Couldn't load: ${esc(e.message)}</div>`;
  }
  badges();
}

/* ---------- keeping the open page current
   The badge polls every minute, but pages used to keep what they drew on load, so a new item lit the badge while
   Needs attention still said "Nothing needs attention" until a reload. Each poll now compares what needs attention
   with what the page drew: Overview redraws its tiles, totals and list in place; Alerts and Findings redraw (keeping
   open groups and the scroll) unless the person is typing, selecting text or in the middle of something there. */
let attSeen = null;   // what needed attention when the current page drew: {set, full}
let lastPoll = 0;
function attSig(o) {
  const all = [...(o.attention || []), ...(o.attention_acked || [])];
  return {
    set: JSON.stringify(all.map(a => [a.key, !!a.acked]).sort()),
    full: JSON.stringify(all.map(a => [a.key, !!a.acked, a.n, a.ts, a.blocked || "", a.snoozed_until || 0]).sort()),
  };
}
const curPage = () => location.hash.replace(/^#\/?/, "").split("?")[0].split("/")[0] || "overview";
const midChoice = el => !!(el && el.querySelector("[data-normal-scope], button:disabled, details.blk[open]"));
function busy() {
  const a = document.activeElement;
  return !!(a && a.matches("input:not([type=checkbox]):not([type=radio]), textarea, select"))
    || String(getSelection()).trim() !== "" || !!$("tr.detail") || midChoice(main());
}
async function keepCurrent(o24, s, tok) {
  const page = curPage();
  if (page === "overview") {
    const hours = +pref("hours", 24);
    const o = hours === 24 ? o24 : await api("/api/overview?hours=" + hours);
    if (tok !== routeToken || !$("#att") || !$("#tiles .tile")) return;  // still drawing: its own data is newer
    $("#health").innerHTML = healthBlock(Object.assign({}, o.health, { model: o.model, notify: o.notify }));
    $("#firstrun").innerHTML = firstRun(o);
    $("#stats").innerHTML = statCards(o);
    if (s.full !== attSeen.full && !midChoice($("#att"))) {
      const open = $("#att details")?.open;
      $("#att").innerHTML = attentionList(o.attention, o.attention_acked);
      if (open && $("#att details")) $("#att details").open = true;
      paintBlocks();
      attSeen = s;
    }
    return;
  }
  if (s.set === attSeen.set || !["alerts", "findings"].includes(page)) { attSeen = s; return; }
  if (busy()) return;  // the next poll tries again
  const open = new Set($$(".grp.open").map(g => g.dataset.sig)), y = scrollY, m = main();
  m.style.minHeight = m.offsetHeight + "px";  // the page keeps its height while it redraws, so the scroll stays put
  try {
    await route();
    if (curPage() !== page) return;
    $$(".grp").forEach(g => { if (open.has(g.dataset.sig)) g.classList.add("open"); });
    scrollTo(0, y);
  } finally { m.style.minHeight = ""; }
}

async function badges() {
  try {
    const tok = routeToken;
    const o = await api("/api/overview?hours=24");
    lastPoll = Date.now();
    const att = o.attention.filter(a => a.severity === "high").length, med = o.attention.filter(a => a.severity === "medium").length;
    const slot = $('.badge-slot[data-k="overview"]');
    if (slot) slot.innerHTML = att ? `<span class="badge">${att}</span>` : med ? `<span class="badge warn">${med}</span>` : "";
    healthList(o.health);  // sets the dot beside the sensor's name
    attCount = att || med;  // the same number as the menu's badge
    setTitle();
    const s = attSig(o);
    if (tok === routeToken && !keepCurrent.busy) {
      if (attSeen) {
        keepCurrent.busy = true;
        try { await keepCurrent(o, s, tok); } finally { keepCurrent.busy = false; }
      }
      if (!attSeen) attSeen = s;  // a page just drew (or redrew above): this is what it shows
    }
    const me = await api("/api/me");
    const f = me.features || FEAT;
    $("#navfoot").innerHTML = (FEAT.demo ? "demo: made-up data" : `${esc(me.user)}${me.tailscale ? " · via Tailscale" : ` · <a href="#" id="logout">sign out</a>`}`) +
      `<div class="faint">IDS-Pi ${esc(f.version || "")}</div>` +
      (f.latest ? `<div class="update"><a href="${esc(f.latest_url || f.homepage || "#")}" target="_blank" rel="noopener noreferrer">Version ${esc(f.latest)} is out</a><br><span class="faint">sudo ids-pi update</span></div>` : "");
    const lo = $("#logout");
    if (lo) lo.onclick = async e => { e.preventDefault(); await post("/logout", {}); location.href = "/login"; };
  } catch (e) { /* the page shows its own errors */ }
}

addEventListener("hashchange", route);
// Redraw for a new width only: on a phone, scrolling shows and hides the address bar, which changes the height
// and fires resize, and redrawing then wiped whatever the person was reading.
let lastWidth = innerWidth;
addEventListener("resize", () => { clearTimeout(window._rs); window._rs = setTimeout(() => { if (innerWidth === lastWidth) return; lastWidth = innerWidth; if (/overview|live|device/.test(location.hash) || !location.hash) route(); }, 400); });
api("/api/me").then(m => { FEAT = m.features || {}; }).catch(() => {}).finally(route);
every.global = setInterval(badges, 60000);
// A tab in the background gets its timers slowed down: catch up as soon as it is looked at again.
document.addEventListener("visibilitychange", () => { if (!document.hidden && Date.now() - lastPoll > 15000) badges(); });
