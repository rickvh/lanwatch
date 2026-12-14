"use strict";

const $ = (id) => document.getElementById(id);
let state = null;
let clockOffset = 0; // server time - client time, ms
let sortKey = "ip", sortDir = 1;
let settingsDirty = false;

// ---- helpers ----
function ipNum(ip) {
  return ip.split(".").reduce((a, o) => a * 256 + (parseInt(o, 10) || 0), 0);
}
const fmt = (iso) => (iso ? new Date(iso).toLocaleString() : "–");
function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  for (const k of kids) e.append(k);
  return e;
}
async function api(method, url, body) {
  const r = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).error || msg; } catch (_) {}
    throw new Error(msg);
  }
}

// ---- sorting ----
const sorters = {
  mac: (d) => d.mac,
  ip: (d) => ipNum(d.ip),
  hostname: (d) => d.hostname.toLowerCase(),
  vendor: (d) => d.vendor.toLowerCase(),
  description: (d) => d.description.toLowerCase(),
  firstSeen: (d) => Date.parse(d.firstSeen),
  lastSeen: (d) => Date.parse(d.lastSeen),
  ports: (d) => d.ports.filter((p) => p.open).length,
};
function sortedDevices() {
  const f = sorters[sortKey];
  return [...state.devices].sort((a, b) => {
    const x = f(a), y = f(b);
    const c = x < y ? -1 : x > y ? 1 : 0;
    return (c || ipNum(a.ip) - ipNum(b.ip)) * sortDir;
  });
}
document.querySelectorAll("th[data-key]").forEach((th) =>
  th.addEventListener("click", () => {
    const k = th.dataset.key;
    if (k === sortKey) sortDir = -sortDir; else { sortKey = k; sortDir = 1; }
    renderTable(true);
  })
);

// ---- rendering ----
function renderSummary() {
  const s = state.summary;
  if (document.activeElement !== $("netdesc")) $("netdesc").value = state.interfaceDescription || "";
  const rows = [
    ["Interface", s.interface],
    ["Subnet", s.subnet],
    ["IP address", s.ip],
    ["MAC address", s.mac],
    ["Gateway", s.gateway || "unknown"],
    ["DHCP server", s.dhcp || "unknown"],
    ["DNS server(s)", s.dns && s.dns.length ? s.dns.join(", ") : "unknown"],
  ];
  const dl = $("summary");
  dl.replaceChildren();
  for (const [k, v] of rows) dl.append(el("dt", { textContent: k }), el("dd", { textContent: v || "–" }));
  dl.append(
    el("dt", { textContent: "Internet" }),
    el("dd", { className: s.internet ? "yes" : "no", textContent: s.internet ? "connected" : "no connection" })
  );
}

function renderIface() {
  const sel = $("s-iface");
  if (document.activeElement === sel) return; // keep the dropdown open while choosing
  sel.replaceChildren(
    ...state.interfaces.map((i) =>
      el("option", {
        value: i.name,
        selected: i.name === state.settings.interface,
        textContent: `${i.name} – ${i.subnet}` + (i.description ? ` – ${i.description}` : ""),
      })
    )
  );
}

function renderSettings() {
  if (settingsDirty) return; // do not clobber what the user is typing
  $("s-method").value = state.settings.method || "mac";
  renderInclude();
  $("s-interval").value = state.settings.interval;
  $("s-ports").value = state.settings.ports;
}

function renderInclude() {
  const list = $("s-include-list");
  const excluded = new Set(state.settings.exclude || []);
  const ip = $("s-method").value === "ip";
  $("s-include").disabled = !ip;
  list.replaceChildren(
    ...state.interfaces.map((i) => {
      const cb = el("input", { type: "checkbox", value: i.name, checked: !excluded.has(i.name) });
      return el("label", { className: "check" }, cb, ` ${i.name} – ${i.subnet}`);
    })
  );
  markSelfInclude();
}

// The selected interface's own subnet is always scanned (ARP).
function markSelfInclude() {
  const self = $("s-iface").value;
  for (const cb of $("s-include-list").querySelectorAll("input")) {
    if (cb.value === self) { cb.checked = true; cb.disabled = true; } else cb.disabled = false;
  }
}

function renderTable(force) {
  const tbody = document.querySelector("#devices tbody");
  if (!force && tbody.contains(document.activeElement)) return; // user is editing a description
  document.querySelectorAll("th[data-key]").forEach((th) => {
    th.classList.toggle("asc", th.dataset.key === sortKey && sortDir === 1);
    th.classList.toggle("desc", th.dataset.key === sortKey && sortDir === -1);
  });
  $("empty").hidden = state.devices.length > 0;
  tbody.replaceChildren(...sortedDevices().map(row));
}

function row(d) {
  const tr = el("tr", { className: d.present ? "present" : "absent" });
  const desc = el("input", { value: d.description, maxLength: 100, disabled: !d.mac, title: d.mac ? "" : "no MAC address known (device is behind a router)" });
  desc.addEventListener("keydown", (e) => { if (e.key === "Enter") desc.blur(); });
  desc.addEventListener("change", async () => {
    try { await api("PUT", `/api/devices/${encodeURIComponent(d.mac)}/description`, { description: desc.value }); }
    catch (e) { showError(e.message); }
  });
  const ports = el("td");
  for (const p of d.ports) {
    ports.append(el("span", {
      className: "port " + (p.open ? "open" : "gone"),
      title: (p.open ? "open, last seen " : "closed, last seen ") + fmt(p.lastSeen),
      textContent: p.port,
    }));
  }
  tr.append(
    el("td", { className: "mono", textContent: d.mac || "–" }),
    el("td", { className: "mono", textContent: d.ip }),
    el("td", { textContent: d.hostname }),
    el("td", { textContent: d.vendor }),
    el("td", {}, desc),
    el("td", { textContent: fmt(d.firstSeen) }),
    el("td", { textContent: fmt(d.lastSeen) }),
    ports
  );
  return tr;
}

function showError(msg) {
  $("error").hidden = !msg;
  $("error").textContent = msg ? msg : "";
}

function renderTimer() {
  if (!state) return;
  $("lastscan").textContent = state.lastScan ? fmt(state.lastScan) : "no completed scan yet";
  if (state.scanning) { $("nextscan").textContent = "scanning…"; return; }
  if (!state.nextScan) { $("nextscan").textContent = "–"; return; }
  const secs = Math.max(0, Math.ceil((Date.parse(state.nextScan) - (Date.now() + clockOffset)) / 1000));
  $("nextscan").textContent = secs > 0 ? `in ${secs}s` : "starting…";
}

// ---- data flow ----
async function refresh() {
  try {
    const r = await fetch("/api/state", { cache: "no-store" });
    if (!r.ok) throw new Error(r.statusText);
    state = await r.json();
    clockOffset = Date.parse(state.serverTime) - Date.now();
    showError(state.error ? "Last scan failed: " + state.error : "");
    renderSummary();
    renderIface();
    renderSettings();
    renderTable(false);
    renderTimer();
  } catch (e) {
    showError("Cannot reach LanWatch: " + e.message);
  }
}

$("settings").addEventListener("input", () => { settingsDirty = true; });
$("s-method").addEventListener("change", () => { $("s-include").disabled = $("s-method").value !== "ip"; });
$("s-iface").addEventListener("change", async () => {
  const s = state.settings;
  try {
    await api("PUT", "/api/settings", {
      interface: $("s-iface").value,
      method: s.method || "mac",
      exclude: s.exclude || [],
      interval: s.interval,
      ports: s.ports,
    });
    settingsDirty = false;
    await refresh();
  } catch (e) {
    showError(e.message);
    $("s-iface").value = s.interface;
  }
});
// auto-save the description of the interface shown in the Network card
$("netdesc").addEventListener("change", async () => {
  const name = state.summary && state.summary.interface;
  if (!name) return;
  try {
    await api("PUT", `/api/interfaces/${encodeURIComponent(name)}/description`, { description: $("netdesc").value.trim() });
    $("saved").textContent = "saved";
    setTimeout(() => ($("saved").textContent = ""), 2000);
    await refresh();
  } catch (e) {
    showError(e.message);
  }
});
$("settings").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    await api("PUT", "/api/settings", {
      interface: state.settings.interface,
      method: $("s-method").value,
      exclude: [...$("s-include-list").querySelectorAll("input:not(:checked)")].map((c) => c.value),
      interval: parseInt($("s-interval").value, 10),
      ports: $("s-ports").value,
    });
    settingsDirty = false;
    $("saved").textContent = "saved";
    setTimeout(() => ($("saved").textContent = ""), 2000);
    await refresh();
  } catch (e) {
    showError(e.message);
  }
});

refresh();
setInterval(refresh, 3000);
setInterval(renderTimer, 500);
