"use strict";
/*
 * Mail-Sandbox UI.
 *
 * Everything shown here ultimately comes from an untrusted e-mail. Rule for
 * this file: data only ever reaches the page as text nodes or as attributes
 * we set explicitly – never as markup. The message body is displayed in a
 * sandboxed iframe that the server additionally locks down by CSP.
 */

/*
 * Anonymous by design: the server has no accounts and no list of analyses.
 * Which analyses are "mine" is known only to this browser (localStorage);
 * each one is reachable solely through its random id.
 */
const mine = {
  key: "mailsandbox.analyses",
  memory: [],
  load() {
    try {
      const stored = JSON.parse(localStorage.getItem(this.key) || "[]");
      this.memory = Array.isArray(stored) ? stored.filter((id) => /^[0-9a-f]{32}$/.test(id)) : [];
    } catch (_) { /* storage blocked (private mode): keep the in-memory list */ }
    return this.memory;
  },
  save(ids) {
    this.memory = ids.slice(0, 200);
    try { localStorage.setItem(this.key, JSON.stringify(this.memory)); } catch (_) { /* in-memory only */ }
  },
  add(id) { this.save([id, ...this.load().filter((other) => other !== id)]); },
  remove(id) { this.save(this.load().filter((other) => other !== id)); },
};

const api = {
  async json(path, options) {
    const response = await fetch(path, options);
    if (!response.ok) {
      let detail = `Fehler ${response.status}`;
      try { detail = (await response.json()).detail || detail; } catch (_) { /* keep default */ }
      throw new Error(detail);
    }
    return response.status === 204 ? null : response.json();
  },
  upload(file) {
    return this.json("/api/analyses", {
      method: "POST",
      body: file,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Filename": encodeURIComponent(file.name),
        "X-Requested-With": "mailsandbox",
      },
    });
  },
  remove(id) {
    return this.json(`/api/analyses/${id}`, { method: "DELETE", headers: { "X-Requested-With": "mailsandbox" } });
  },
  lookup(ids) {
    return this.json("/api/analyses/lookup", {
      method: "POST",
      body: JSON.stringify({ ids }),
      headers: { "Content-Type": "application/json", "X-Requested-With": "mailsandbox" },
    });
  },
};

/** Tiny DOM builder: h("div", {class: "x"}, "text", childNode, ...) */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key === "class") el.className = value;
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const VERDICT = {
  malicious: { icon: "!", title: "Gefährlich – nicht öffnen", text: "Mindestens ein Befund weist eindeutig auf Schadsoftware oder Betrug hin." },
  suspicious: { icon: "!", title: "Verdächtig – Vorsicht", text: "Es gibt deutliche Warnzeichen. Nicht öffnen, nichts anklicken; im Zweifel beim Absender auf anderem Weg nachfragen." },
  notice: { icon: "i", title: "Hinweise beachten", text: "Kein klarer Schadbefund, aber Auffälligkeiten oder eine unvollständige Prüfung." },
  clean: { icon: "✓", title: "Keine Bedrohung gefunden", text: "Die Prüfungen haben nichts Auffälliges ergeben. Das ist kein Beweis für Unbedenklichkeit – neue Schadsoftware kann unerkannt bleiben." },
};
const SEVERITY = { critical: "Kritisch", high: "Hoch", medium: "Mittel", low: "Niedrig", info: "Info" };
const ORIGIN = { upload: "Hochgeladene Datei", attachment: "Anhang", inline: "Eingebettet in Nachricht", archive: "Aus Archiv", embedded: "In Dokument eingebettet" };
const FLAGS = {
  "text-mismatch": ["Text ≠ Ziel", false], "ip-host": ["IP-Adresse", false], "userinfo": ["@-Trick", false],
  "punycode": ["Sonderzeichen-Domain", false], "dangerous-scheme": ["Gefährliches Protokoll", false],
  "risky-download": ["Programm-Download", false], "shortener": ["Kurzlink", true],
  "odd-port": ["Ungewöhnlicher Port", true], "malformed": ["Fehlerhaft", true],
};

const state = { list: [], selected: null, record: null, tab: "findings", timer: null };
/** replaceChildren() that ignores null/false entries (it would print "null" otherwise). */
function mount(parent, ...nodes) {
  parent.replaceChildren(...nodes.flat().filter((node) => node !== null && node !== undefined && node !== false));
}
const $ = (id) => document.getElementById(id);

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}
function formatTime(seconds) {
  return new Date(seconds * 1000).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" });
}
function artifactUrl(id, name) {
  return `/api/analyses/${encodeURIComponent(id)}/artifacts/${encodeURIComponent(name)}`;
}
function walk(node, visit) {
  visit(node);
  (node.children || []).forEach((child) => walk(child, visit));
}

/* ---------------- engines ---------------- */

async function loadHealth() {
  const box = $("engines");
  try {
    const health = await api.json("/api/health");
    const e = health.engines || {};
    const chips = [];
    if (e.error) {
      chips.push(h("span", { class: "chip bad" }, e.error));
    } else {
      const clam = e.clamav || {};
      chips.push(h("span", { class: `chip ${clam.available ? "ok" : "bad"}`, title: clam.version || clam.error || "" },
        clam.available ? "Virenscanner aktiv" : "Virenscanner nicht verfügbar"));
      const yara = e.yara || {};
      chips.push(h("span", { class: `chip ${yara.available ? "ok" : "bad"}`, title: yara.error || "" },
        yara.available ? `${yara.rules} YARA-Regeln` : "YARA nicht verfügbar"));
      const iso = { netns: ["ok", "Analyse ohne Netzwerk"], container: ["ok", "Analyse im isolierten Container"], none: ["warn", "Keine Netzwerk-Isolation"] }[e.isolation] || ["warn", "Isolation unbekannt"];
      chips.push(h("span", { class: `chip ${iso[0]}` }, iso[1]));
    }
    box.replaceChildren(...chips);
    $("dropzone-hint").textContent = `.eml, .msg oder ein einzelner Anhang · max. ${health.max_upload_mb} MB`;
    $("retention").textContent = health.retention_hours > 0 ? `werden nach ${health.retention_hours} h gelöscht` : "";
  } catch (error) {
    box.replaceChildren(h("span", { class: "chip bad" }, "Status nicht abrufbar"));
  }
}

/* ---------------- list ---------------- */

function renderList() {
  const list = $("analysis-list");
  if (!state.list.length) {
    list.replaceChildren(h("li", { class: "empty" }, "Noch keine Analysen in diesem Browser."));
    return;
  }
  list.replaceChildren(...state.list.map((item) => {
    const working = item.status === "queued" || item.status === "running";
    const dot = working ? "working" : (item.status === "error" ? "" : item.verdict);
    const label = working ? "wird geprüft …" : item.status === "error" ? "Fehler"
      : (VERDICT[item.verdict] || {}).title || item.verdict;
    return h("li", null, h("button", {
      class: `analysis-item${item.id === state.selected ? " active" : ""}`, type: "button",
      onclick: () => { location.hash = `#/a/${item.id}`; },
    },
      h("span", { class: `dot ${dot}` }),
      h("span", null,
        h("div", { class: "name", title: item.filename }, item.filename),
        h("div", { class: "meta" }, `${label} · ${formatTime(item.created_at)}`))));
  }));
}

async function refreshList() {
  const ids = mine.load();
  try {
    state.list = ids.length ? await api.lookup(ids) : [];
  } catch (_) {
    return;
  }
  // Forget ids the server no longer knows (deleted or expired).
  const alive = new Set(state.list.map((item) => item.id));
  if (ids.some((id) => !alive.has(id))) mine.save(ids.filter((id) => alive.has(id)));
  renderList();
  const busy = state.list.some((item) => item.status === "queued" || item.status === "running");
  clearTimeout(state.timer);
  if (busy) state.timer = setTimeout(tick, 1500);
}

async function tick() {
  await refreshList();
  const current = state.list.find((item) => item.id === state.selected);
  if (current && state.record && current.status !== state.record.status) await loadDetail(state.selected);
}

/* ---------------- upload ---------------- */

async function uploadFiles(files) {
  const errorBox = $("upload-error");
  errorBox.hidden = true;
  let lastId = null;
  for (const file of files) {
    try {
      lastId = (await api.upload(file)).id;
      mine.add(lastId);
    } catch (error) {
      errorBox.textContent = `„${file.name}“: ${error.message}`;
      errorBox.hidden = false;
    }
  }
  await refreshList();
  if (lastId) location.hash = `#/a/${lastId}`;
}

function setupUpload() {
  const zone = $("dropzone");
  const input = $("file-input");
  input.addEventListener("change", () => { uploadFiles([...input.files]); input.value = ""; });
  zone.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); input.click(); } });
  ["dragenter", "dragover"].forEach((type) => zone.addEventListener(type, (event) => { event.preventDefault(); zone.classList.add("over"); }));
  ["dragleave", "drop"].forEach((type) => zone.addEventListener(type, () => zone.classList.remove("over")));
  // Dropping a file anywhere on the page must never make the browser open it.
  window.addEventListener("dragover", (event) => event.preventDefault());
  window.addEventListener("drop", (event) => {
    event.preventDefault();
    if (event.dataTransfer && event.dataTransfer.files.length) uploadFiles([...event.dataTransfer.files]);
  });
}

/* ---------------- detail ---------------- */

function renderPlaceholder() {
  $("detail").replaceChildren(h("div", { class: "placeholder" },
    h("h2", null, "Verdächtige E-Mail? Hier gefahrlos ansehen."),
    h("p", null, "Speichern Sie die Nachricht als Datei (.eml oder .msg) oder nur den Anhang und ziehen Sie die Datei in das Feld links."),
    h("ul", null,
      h("li", null, "Die Datei wird in einer abgeschotteten Umgebung ohne Internetzugang zerlegt – nichts davon wird auf Ihrem Gerät ausgeführt."),
      h("li", null, "Virenscanner, Erkennungsregeln und Prüfungen auf Phishing-Merkmale laufen automatisch."),
      h("li", null, "Sie sehen Nachricht und Anhänge nur als entschärfte Darstellung: Links sind deaktiviert, externe Inhalte blockiert, Dokumente werden als Bilder gezeigt."),
      h("li", null, "Anonym und ohne Anmeldung: kein Konto, keine Protokollierung, wer was hochlädt. Ein Ergebnis sieht nur, wer dessen Link kennt; die Liste links liegt allein in diesem Browser."))));
}

function findingCard(f, showFile) {
  return h("div", { class: `card finding ${f.severity}` },
    h("span", { class: `sev ${f.severity}` }, SEVERITY[f.severity] || f.severity),
    h("div", null,
      h("h3", null, f.title),
      showFile && f.file ? h("div", { class: "where" }, `in: ${f.file}`) : null,
      f.detail ? h("p", { class: "detail-text" }, f.detail) : null,
      f.evidence && f.evidence.length ? h("ul", { class: "evidence" }, f.evidence.map((e) => h("li", null, e))) : null));
}

function authChip(name, value) {
  const cls = value === "pass" ? "ok" : (value === "fail" || value === "softfail" || value === "permerror") ? "bad" : "warn";
  return h("span", { class: `chip ${cls}` }, `${name}: ${value || "keine Angabe"}`);
}

function mailView(id, node) {
  const mail = node.email;
  const hd = mail.headers || {};
  const rows = [["Von", hd.from], ["An", hd.to], ["Kopie", hd.cc], ["Betreff", hd.subject], ["Datum", hd.date], ["Antwort an", hd.reply_to]]
    .filter(([, value]) => value);
  const header = h("div", { class: "card" },
    h("dl", { class: "kv" }, rows.flatMap(([key, value]) => [h("dt", null, key), h("dd", null, value)])),
    h("div", { class: "auth-row" }, authChip("SPF", mail.auth.spf), authChip("DKIM", mail.auth.dkim), authChip("DMARC", mail.auth.dmarc)),
    (mail.notes || []).map((note) => h("p", { class: "hint" }, note)));

  const holder = h("div", null);
  const hasHtml = Boolean(mail.body_artifact);
  const show = (mode) => {
    buttons.forEach(([m, button]) => button.setAttribute("aria-pressed", String(m === mode)));
    if (mode === "html") {
      // sandbox="" = no scripts, no forms, no popups, no navigation of this page.
      holder.replaceChildren(h("iframe", {
        class: "mailframe", sandbox: "", referrerpolicy: "no-referrer", title: "Entschärfte Ansicht der Nachricht",
        src: artifactUrl(id, mail.body_artifact),
      }));
    } else {
      holder.replaceChildren(h("pre", { class: "textview" }, mail.text || "(Die Nachricht enthält keinen Textteil.)"));
    }
  };
  const buttons = [];
  if (hasHtml) buttons.push(["html", h("button", { type: "button", onclick: () => show("html") }, "Entschärfte Ansicht")]);
  buttons.push(["text", h("button", { type: "button", onclick: () => show("text") }, "Nur Text")]);
  const blocked = mail.remote_images_blocked;
  const body = h("div", { class: "card" },
    h("div", { class: "viewbar" },
      h("div", { class: "segmented" }, buttons.map(([, button]) => button)),
      h("span", { class: "hint" }, hasHtml
        ? `Links sind deaktiviert (Ziel beim Überfahren; verbindlich: Reiter „Links“)${blocked ? ` · ${blocked} externe${blocked === 1 ? "s Bild" : " Bilder"} blockiert` : ""}`
        : "Diese Nachricht hat keinen HTML-Teil.")),
    holder);
  show(hasHtml ? "html" : "text");
  return [header, body];
}

function linksTable(links) {
  if (!links.length) return h("p", { class: "empty" }, "Keine Links gefunden.");
  return h("div", { class: "card" }, h("table", { class: "links" },
    h("thead", null, h("tr", null, h("th", null, "Angezeigter Text"), h("th", null, "Tatsächliches Ziel (entschärft)"), h("th", null, "Auffälligkeiten"))),
    h("tbody", null, links.map((link) => h("tr", null,
      h("td", null, link.text || "–"),
      h("td", { class: "url" }, link.url),
      h("td", null, link.flags.length
        ? link.flags.map((flag) => h("span", { class: `flag${(FLAGS[flag] || [])[1] ? " soft" : ""}` }, (FLAGS[flag] || [flag])[0]))
        : "–"))))));
}

function worstSeverity(node) {
  const order = ["critical", "high", "medium", "low", "info"];
  let worst = null;
  walk(node, (n) => (n.findings || []).forEach((f) => {
    if (worst === null || order.indexOf(f.severity) < order.indexOf(worst)) worst = f.severity;
  }));
  return worst;
}

function fileCard(id, node, isRoot, expand) {
  const worst = worstSeverity(node);
  const dot = worst === "critical" ? "malicious" : worst === "high" ? "suspicious" : worst === "medium" ? "notice" : "clean";
  const av = node.av || {};
  const avText = av.result === "found" ? `Virenscanner: ${av.signature}` : av.result === "clean" ? "Virenscanner: unauffällig"
    : av.result === "error" ? "Virenscanner: Fehler" : "Virenscanner: nicht geprüft";
  const preview = node.preview || {};
  const body = h("div", { class: "body" },
    h("div", { class: "minor" }, `${ORIGIN[node.origin] || node.origin} · ${avText}`),
    h("div", { class: "minor" }, "SHA-256: ", h("code", null, node.sha256)),
    (node.findings || []).map((f) => findingCard(f, false)),
    node.email && !isRoot ? mailView(id, node) : null,
    node.links && node.links.length ? [h("h3", null, "Links im Dokument"), linksTable(node.links)] : null,
    preview.pages && preview.pages.length ? h("div", { class: "pages" },
      preview.pages.map((name, index) => h("figure", null,
        h("figcaption", null, `Als Bild gerenderte Vorschau · Seite ${index + 1}`),
        h("img", { src: artifactUrl(id, name), alt: `Vorschau Seite ${index + 1}`, loading: "lazy" })))) : null,
    preview.note ? h("p", { class: "hint" }, preview.note) : null,
    preview.text ? [h("div", { class: "minor" }, preview.text_label), h("pre", { class: "textview" }, preview.text)] : null,
    node.children && node.children.length ? h("div", { class: "children" }, node.children.map((child) => fileCard(id, child, false, expand))) : null);
  return h("details", { class: "card file", open: isRoot || expand || worst === "critical" || worst === "high" },
    h("summary", null,
      h("span", { class: `dot ${dot}` }),
      h("span", null,
        h("div", { class: "fname" }, node.name),
        h("div", { class: "fmeta" }, `${node.type.label} · ${formatSize(node.size)}`)),
      h("span", { class: "fmeta more" }, (node.findings || []).length ? `${node.findings.length} Befund${node.findings.length === 1 ? "" : "e"}` : "")),
    body);
}

function technicalView(record) {
  const report = record.report;
  const e = report.engines || {};
  const clam = e.clamav || {};
  const cards = [h("div", { class: "card" },
    h("h3", null, "Prüfumgebung"),
    h("dl", { class: "kv" },
      h("dt", null, "Virenscanner"), h("dd", null, clam.available ? `${clam.version} · ${clam.scanned || 0} Dateien geprüft` : `nicht verfügbar (${clam.error || "unbekannt"})`),
      h("dt", null, "YARA"), h("dd", null, (e.yara || {}).available ? `${e.yara.rules} Regeln` : "nicht verfügbar"),
      h("dt", null, "Isolation"), h("dd", null, { netns: "eigener Netzwerk-Namensraum ohne Verbindung", container: "Container ohne Netzwerkzugang", none: "keine" }[e.isolation] || "unbekannt"),
      h("dt", null, "Dauer"), h("dd", null, `${((report.duration_ms || 0) / 1000).toFixed(1)} s`),
      h("dt", null, "Dateien"), h("dd", null, String((report.stats || {}).files || 1))))];
  const mail = report.root.email;
  if (mail && mail.raw_headers) {
    cards.push(h("div", { class: "card" }, h("h3", null, "Kopfzeilen (Rohdaten)"), h("pre", { class: "textview" }, mail.raw_headers)));
  }
  return cards;
}

function renderDetail() {
  const record = state.record;
  const detail = $("detail");
  if (!record) { renderPlaceholder(); return; }
  const removeButton = h("button", {
    class: "btn danger", type: "button",
    onclick: async () => {
      if (!confirm("Analyse und Vorschauen endgültig löschen?")) return;
      await api.remove(record.id);
      mine.remove(record.id);
      location.hash = "";
      await refreshList();
    },
  }, "Löschen");

  if (record.status === "queued" || record.status === "running") {
    detail.replaceChildren(h("div", { class: "verdict working" },
      h("div", { class: "icon" }, "…"),
      h("div", null, h("h2", null, "Wird geprüft …"), h("p", null, `„${record.filename}“ wird in der Sandbox zerlegt und gescannt.`)),
      removeButton));
    return;
  }
  if (record.status === "error" || !record.report) {
    detail.replaceChildren(h("div", { class: "verdict failed" },
      h("div", { class: "icon" }, "?"),
      h("div", null, h("h2", null, "Analyse fehlgeschlagen"),
        h("p", null, `${record.error || "Unbekannter Fehler"} – die Datei wurde nicht geprüft und sollte nicht geöffnet werden.`)),
      removeButton));
    return;
  }

  const report = record.report;
  const root = report.root;
  const verdict = VERDICT[report.verdict.level] || VERDICT.notice;
  const counts = report.verdict.counts || {};
  const summary = ["critical", "high", "medium"].filter((s) => counts[s]).map((s) => `${counts[s]}× ${SEVERITY[s]}`).join(" · ");

  const caveats = [];
  const engines = report.engines || {};
  if (!(engines.clamav || {}).available) caveats.push("Der Virenscanner war bei dieser Analyse nicht verfügbar – es liefen nur Regeln und Heuristiken.");
  else if ((engines.clamav || {}).errors) caveats.push("Der Virenscanner konnte nicht alle Dateien prüfen.");
  if (report.truncated) caveats.push("Die Analyse ist unvollständig: Limits für Größe, Anzahl oder Verschachtelung wurden erreicht.");
  if (engines.isolation === "none") caveats.push("Keine Netzwerk-Isolation verfügbar – Bildvorschauen von Dokumenten wurden deshalb nicht erzeugt.");

  let fileCount = 0;
  const links = [];
  walk(root, (node) => { fileCount += 1; });
  if (root.email) links.push(...root.email.links);

  const tabs = [
    ["findings", "Befunde", report.findings.length],
    root.email ? ["message", "Nachricht", null] : null,
    root.email ? ["links", "Links", links.length] : null,
    ["files", root.email ? "Anhänge & Dateien" : "Datei", fileCount - (root.email ? 1 : 0) || null],
    ["tech", "Technik", null],
  ].filter(Boolean);
  if (!tabs.some(([key]) => key === state.tab)) state.tab = "findings";

  let content;
  if (state.tab === "findings") {
    content = report.findings.length
      ? report.findings.map((f) => findingCard(f, true))
      : [h("p", { class: "empty" }, "Keine Befunde.")];
  } else if (state.tab === "message") {
    content = mailView(record.id, root);
  } else if (state.tab === "links") {
    content = [linksTable(links)];
  } else if (state.tab === "files") {
    content = root.email
      ? (root.children.length ? root.children.map((child) => fileCard(record.id, child, false, fileCount <= 6)) : [h("p", { class: "empty" }, "Die Nachricht hat keine Anhänge.")])
      : [fileCard(record.id, root, true, fileCount <= 6)];
  } else {
    content = technicalView(record);
  }

  mount(detail,
    h("div", { class: `verdict ${report.verdict.level}` },
      h("div", { class: "icon" }, verdict.icon),
      h("div", null, h("h2", null, verdict.title), h("p", null, verdict.text), summary ? h("p", { class: "hint" }, summary) : null),
      removeButton),
    caveats.length ? h("div", { class: "caveats" }, caveats.map((text) => h("div", { class: "caveat" }, text))) : null,
    h("div", { class: "facts" },
      h("span", null, record.filename), h("span", null, formatSize(record.size)), h("span", null, formatTime(record.created_at)),
      h("span", null, "SHA-256 ", h("code", null, record.sha256)),
      h("span", null, "Wer den Link dieser Seite kennt, kann das Ergebnis sehen und löschen.")),
    h("div", { class: "tabs", role: "tablist" }, tabs.map(([key, label, count]) => h("button", {
      class: "tab", type: "button", role: "tab", "aria-selected": String(key === state.tab),
      onclick: () => { state.tab = key; renderDetail(); },
    }, label, count ? h("span", { class: "count" }, `(${count})`) : null))),
    h("div", { role: "tabpanel" }, content));
}

async function loadDetail(id) {
  try {
    state.record = await api.json(`/api/analyses/${id}`);
  } catch (_) {
    state.record = null;
    state.selected = null;
    mine.remove(id);
    renderMissing();
    return;
  }
  // Opened through a link someone passed on: remember it here as well.
  if (!mine.load().includes(id)) { mine.add(id); refreshList(); }
  renderDetail();
}

function renderMissing() {
  mount($("detail"), h("div", { class: "placeholder" },
    h("h2", null, "Diese Analyse gibt es nicht (mehr)."),
    h("p", null, "Sie wurde gelöscht, ist abgelaufen oder der Link ist unvollständig.")));
}

async function route() {
  const match = location.hash.match(/^#\/a\/([0-9a-f]{32})$/);
  const id = match ? match[1] : null;
  if (id !== state.selected) state.tab = "findings";
  state.selected = id;
  renderList();
  if (id) await loadDetail(id);
  else { state.record = null; renderDetail(); }
}

window.addEventListener("hashchange", route);
setupUpload();
loadHealth();
refreshList().then(route);
