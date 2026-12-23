/* peelr 3.1 UI: scan, triage, diff, history. Vanilla JS, no dependencies. */
"use strict";

const GROUPS = [
  { id: "all",       label: "All",        cats: null },
  { id: "secrets",   label: "Secrets",    cats: ["api_keys", "credentials"] },
  { id: "sinks",     label: "DOM sinks",  cats: ["xss"] },
  { id: "endpoints", label: "Endpoints",  cats: ["endpoints"] },
  { id: "maps",      label: "Source maps", cats: ["source_maps"] },
  { id: "parameters", label: "Parameters", cats: ["parameters"] },
  { id: "paths",     label: "Paths",      cats: ["paths"] },
  { id: "emails",    label: "Emails",     cats: ["emails"] },
  { id: "comments",  label: "Comments",   cats: ["comments"] },
];

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const FINDINGS_PER_PAGE = 60;

const state = {
  jobId: null,
  job: null,
  historyView: null,
  pollTimer: null,
  polling: false,
  renderToken: "",
  filters: { group: "all", severity: "all", search: "", source: "all", diff: "all" },
  dismissed: new Set(),
  showDismissed: false,
  expanded: new Set(),
  collapsed: new Set(),
  pagesShown: {},
  rowsByKey: {},
  historyRecords: [],
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ---------------- URL state ---------------- */

function readFiltersFromURL() {
  const q = new URLSearchParams(window.location.search);
  const group = q.get("group");
  if (group && GROUPS.some((g) => g.id === group)) state.filters.group = group;
  const sev = q.get("sev");
  if (["all", "critical", "high", "medium", "low"].includes(sev)) state.filters.severity = sev;
  const diff = q.get("diff");
  if (["all", "new", "resolved", "unchanged"].includes(diff)) state.filters.diff = diff;
  state.filters.source = q.get("src") || "all";
  state.filters.search = q.get("q") || "";
  $("search").value = state.filters.search;
  $("sev-filter").value = state.filters.severity;
  $("diff-filter").value = state.filters.diff;
}

function writeFiltersToURL() {
  const q = new URLSearchParams();
  if (state.filters.group !== "all") q.set("group", state.filters.group);
  if (state.filters.severity !== "all") q.set("sev", state.filters.severity);
  if (state.filters.diff !== "all") q.set("diff", state.filters.diff);
  if (state.filters.source !== "all") q.set("src", state.filters.source);
  if (state.filters.search.trim()) q.set("q", state.filters.search.trim());
  const qs = q.toString();
  window.history.replaceState(null, "", qs ? "?" + qs : window.location.pathname);
}

/* ---------------- scan lifecycle ---------------- */

$("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  startScan();
});

$("clear").addEventListener("click", () => {
  $("urls").value = "";
  $("file").value = "";
  $("jsfiles").value = "";
  renderPicked();
  hideScanError();
});

$("file").addEventListener("change", renderPicked);
$("jsfiles").addEventListener("change", renderPicked);

function renderPicked() {
  const box = $("picked-files");
  const items = [];
  for (const f of $("file").files) items.push({ kind: "url list", name: f.name, id: "list:" + f.name });
  for (const f of $("jsfiles").files) items.push({ kind: "js", name: f.name, id: "js:" + f.name });
  box.innerHTML = items.map((it) => `
    <div class="picked-file">
      <span>${esc(it.name)} <span class="muted">${esc(it.kind)}</span></span>
    </div>`).join("");
}

function showScanError(msg) {
  const el = $("scan-error");
  el.textContent = msg;
  el.hidden = false;
}
function hideScanError() { $("scan-error").hidden = true; }

async function startScan() {
  const urls = $("urls").value.trim();
  const urlFiles = [...$("file").files];
  const jsFiles = [...$("jsfiles").files];
  if (!urls && !urlFiles.length && !jsFiles.length) {
    showScanError("Paste some URLs or choose a URL list or JS files first.");
    return;
  }
  hideScanError();
  stopPolling();
  state.historyView = null;
  state.job = null;
  state.jobId = null;
  state.filters = { group: "all", severity: "all", search: "", source: "all", diff: "all" };
  state.dismissed = new Set();
  state.showDismissed = false;
  state.expanded = new Set();
  state.collapsed = new Set();
  state.pagesShown = {};
  $("search").value = "";
  $("sev-filter").value = "all";
  $("diff-filter").value = "all";
  writeFiltersToURL();
  $("empty-state").hidden = true;
  $("results-section").hidden = false;
  $("snapshot-banner").hidden = true;

  const form = new FormData();
  if (urls) form.append("urls", urls);
  for (const f of urlFiles) form.append("file", f);
  for (const f of jsFiles) form.append("jsfile", f);

  const btn = $("scan");
  btn.disabled = true;
  btn.textContent = "Scanning…";
  try {
    const res = await fetch("/api/jobs", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "scan failed to start");
    state.jobId = data.job_id;
    state.job = {
      id: data.job_id, status: "queued", total: 0, completed: 0,
      results: [], diffs: {},
    };
    $("result-title").textContent = "Scan results";
    state.renderToken = "";
    render();
    startPolling();
  } catch (err) {
    showScanError(err.message || "scan failed to start");
    $("results-section").hidden = true;
    $("empty-state").hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan";
  }
}

function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(pollJob, 700);
  pollJob();
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function pollJob() {
  if (!state.jobId || state.polling) return;
  state.polling = true;
  try {
    const res = await fetch("/api/jobs/" + encodeURIComponent(state.jobId));
    if (!res.ok) throw new Error("job lost");
    state.job = await res.json();
    render();
    if (state.job.status === "completed" || state.job.status === "failed") stopPolling();
  } catch (err) {
    stopPolling();
    showScanError("Lost contact with the scan. Start it again or reload.");
  } finally {
    state.polling = false;
  }
}

/* ---------------- models ---------------- */

function fingerprint(f) {
  return `${f.category}:${f.type}:${f.value}:${f.line}`;
}

function computeDiff(prevFindings, currFindings) {
  const prev = new Map(prevFindings.map((f) => [fingerprint(f), f]));
  const curr = new Map(currFindings.map((f) => [fingerprint(f), f]));
  const added = [];
  const gone = [];
  let unchanged = 0;
  for (const [k, f] of curr) {
    if (prev.has(k)) unchanged++;
    else added.push(f);
  }
  for (const [k, f] of prev) {
    if (!curr.has(k)) gone.push(f);
  }
  return { new: added, gone, unchanged };
}

function historyAsResult(rec) {
  return {
    id: rec.source_id,
    name: rec.name,
    origin: rec.origin,
    kind: rec.kind || "js",
    status: "completed",
    findings: rec.findings || [],
    history: true,
  };
}

function sourcesForView() {
  if (state.historyView) return [historyAsResult(state.historyView)];
  if (state.job && state.job.results) return state.job.results.map((r) => ({ ...r, findings: r.findings || [] }));
  return [];
}

function diffInfoFor(source) {
  if (state.historyView) {
    const live = state.job && state.job.results && state.job.results.find((r) => r.id === state.historyView.source_id);
    if (live) {
      const d = computeDiff(source.findings || [], live.findings || []);
      return { isFirstScan: false, new: d.new, gone: d.gone, unchanged: d.unchanged, historyCompare: true };
    }
    return null;
  }
  if (state.job && state.job.diffs) {
    const d = state.job.diffs[source.id];
    if (!d) return null;
    return {
      isFirstScan: !!d.is_first_scan,
      new: d.new || [],
      gone: d.gone || [],
      unchanged: d.unchanged || 0,
    };
  }
  return null;
}

function rowsForSource(source) {
  const diff = diffInfoFor(source);
  const newKeys = new Set();
  if (diff && !diff.isFirstScan) {
    for (const f of diff.new || []) newKeys.add(fingerprint(f));
  }
  const rows = (source.findings || []).map((f) => ({
    ...f,
    _key: f.id || fingerprint(f),
    _status: newKeys.has(fingerprint(f)) ? "new" : (diff && !diff.isFirstScan ? "unchanged" : ""),
    _resolved: false,
  }));
  if (diff && !diff.isFirstScan) {
    for (const f of diff.gone || []) {
      rows.push({
        ...f,
        _key: "resolved:" + (f.id || fingerprint(f)),
        _status: "resolved",
        _resolved: true,
      });
    }
  }
  return rows;
}

/* ---------------- rendering ---------------- */

function render() {
  if (!state.historyView && !state.job) {
    $("empty-state").hidden = false;
    $("results-section").hidden = true;
    return;
  }
  $("empty-state").hidden = true;
  $("results-section").hidden = false;

  const isHistory = !!state.historyView;
  const sources = sourcesForView();
  const allRows = [];
  for (const s of sources) {
    for (const row of rowsForSource(s)) allRows.push(row);
  }

  // banner
  const banner = $("snapshot-banner");
  if (isHistory) {
    banner.hidden = false;
    $("snapshot-text").textContent =
      `History snapshot: ${state.historyView.name}, saved ${state.historyView.scanned_at || "unknown time"}, ${(state.historyView.findings || []).length} findings`;
    $("back-to-scan").hidden = !state.job;
  } else {
    banner.hidden = true;
  }

  // summary header and progress
  $("result-title").textContent = isHistory ? "History snapshot" : "Scan results";
  const job = state.job;
  const statusEl = $("job-status");
  let status = isHistory ? "saved" : (job ? job.status : "queued");
  statusEl.textContent = status;
  statusEl.dataset.status = status;
  if (isHistory) {
    $("progress-wrap").hidden = true;
  } else {
    $("progress-wrap").hidden = false;
    const total = job ? job.total : 0;
    const done = job ? job.completed : 0;
    const pct = total ? done / total : 0;
    $("bar").style.transform = `scaleX(${pct})`;
    let text = `${done} of ${total} sources analyzed`;
    if (job && job.status === "completed") text = `${total} sources analyzed`;
    if (job && job.diffs && Object.values(job.diffs).some((d) => d.is_first_scan) && done === total) {
      text += "; first scan";
    }
    $("progress-text").textContent = text;
  }

  // stats on current findings (exclude resolved ghosts)
  const currentRows = allRows.filter((r) => !r._resolved);
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let secrets = 0;
  let maps = 0;
  for (const f of currentRows) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
    if (f.category === "api_keys" || f.category === "credentials") secrets++;
    if (f.category === "source_maps") maps++;
  }
  const topSev = SEV_ORDER.find((s) => counts[s] > 0);
  const diffCounts = { added: 0, gone: 0 };
  for (const s of sources) {
    const d = diffInfoFor(s);
    if (d && !d.isFirstScan) {
      diffCounts.added += (d.new || []).length;
      diffCounts.gone += (d.gone || []).length;
    }
  }
  const stats = [
    stat(String(sources.length), "Sources"),
    stat(String(currentRows.length), "Findings"),
    stat(String(counts.critical), "Critical", counts.critical ? "critical" : ""),
    stat(String(counts.high), "High", counts.high ? "high" : ""),
    stat(String(secrets), "Secrets"),
    stat(String(maps), "Source maps", maps ? "accent" : ""),
  ];
  if (diffCounts.added || diffCounts.gone) {
    stats.push(stat(`+${diffCounts.added} / -${diffCounts.gone}`, "New / resolved", diffCounts.added ? "high" : "ok"));
  }
  stats.push(stat(topSev ? topSev : "clean", "Top severity", topSev ? "" : "ok"));
  $("stats").innerHTML = stats.join("");

  renderFileStatus(sources);
  renderTabs(allRows);
  renderSourceFilter(sources);

  // Only replace file list HTML when something rendered changed.
  renderFiles(sources);
}

function stat(value, label, tone) {
  return `<div class="stat"${tone ? ` data-tone="${tone}"` : ""}>
    <span class="stat-value">${esc(value)}</span>
    <span class="stat-label">${esc(label)}</span>
  </div>`;
}

function renderFileStatus(sources) {
  const box = $("file-status");
  if (state.historyView) { box.innerHTML = ""; box.dataset.html = ""; return; }
  let html;
  if (state.job && state.job.status === "completed" && sources.length > 8) {
    html = `<span class="file-chip"><span class="chip-state">${sources.length} sources processed</span></span>`;
  } else {
    html = sources.map((r) => {
      const st = r.status || "queued";
      return `<span class="file-chip" data-status="${esc(st)}">
        <span class="chip-name">${esc(r.name || r.origin || r.id)}</span>
        <span class="chip-state">${esc(st)}</span>
      </span>`;
    }).join("");
  }
  if (box.dataset.html !== html) {
    box.innerHTML = html;
    box.dataset.html = html;
  }
}

function renderTabs(allRows) {
  const byCat = {};
  let total = 0;
  for (const r of allRows) {
    if (r._resolved) continue;
    byCat[r.category] = (byCat[r.category] || 0) + 1;
    total++;
  }
  const tabs = $("cat-tabs");
  const html = GROUPS.map((g) => {
    const n = g.cats ? g.cats.reduce((sum, c) => sum + (byCat[c] || 0), 0) : total;
    const selected = state.filters.group === g.id;
    return `<button class="tab" role="tab" type="button" data-group="${g.id}" aria-selected="${selected}">
      ${esc(g.label)} <span class="count">${n}</span>
    </button>`;
  }).join("");
  if (tabs.dataset.html !== html) {
    tabs.innerHTML = html;
    tabs.dataset.html = html;
    tabs.querySelectorAll(".tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.filters.group = tab.dataset.group;
        writeFiltersToURL();
        state.renderToken = "";
        render();
      });
    });
  }
}

function renderSourceFilter(sources) {
  const sel = $("file-filter");
  const options = [`<option value="all">All sources</option>`].concat(
    sources.map((s) => {
      const label = s.name || s.origin || s.id;
      const short = label.length > 64 ? label.slice(0, 61) + "…" : label;
      return `<option value="${esc(s.id)}">${esc(short)}</option>`;
    })
  ).join("");
  if (sel.dataset.html !== options) {
    sel.innerHTML = options;
    sel.dataset.html = options;
  }
  const has = state.filters.source === "all" || sources.some((s) => s.id === state.filters.source);
  if (!has) state.filters.source = "all";
  sel.value = state.filters.source;
}

function groupFor(id) {
  return GROUPS.find((g) => g.id === id) || GROUPS[0];
}

function rowPasses(row, source) {
  const grp = groupFor(state.filters.group);
  if (grp.cats && !grp.cats.includes(row.category)) return false;
  const rank = SEV_RANK[row.severity] ?? 0;
  if (state.filters.severity === "critical" && rank < 4) return false;
  if (state.filters.severity === "high" && rank < 3) return false;
  if (state.filters.severity === "medium" && rank < 2) return false;
  if (state.filters.severity === "low" && rank < 1) return false;
  if (state.filters.diff !== "all") {
    const status = row._status || "unchanged";
    if (state.filters.diff === "unchanged") {
      if (status === "new" || status === "resolved") return false;
    } else if (status !== state.filters.diff) {
      return false;
    }
  }
  if (!state.showDismissed && !row._resolved && state.dismissed.has(row.id)) return false;
  if (state.filters.source !== "all" && source.id !== state.filters.source) return false;
  const q = state.filters.search.trim().toLowerCase();
  if (q) {
    const hay = [
      row.title, row.value, row.note, row.type, row.category,
      row.severity, row.confidence, row.line, row.column,
      source.name, source.origin, row._status,
    ].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function renderFiles(sources) {
  const filesEl = $("files");
  const cards = [];
  let anyVisible = false;
  const visibleRows = [];
  const sorted = [...sources].sort((a, b) => fileRiskRank(b) - fileRiskRank(a));
  for (const source of sorted) {
    if (state.filters.source !== "all" && source.id !== state.filters.source) continue;
    const rows = rowsForSource(source);
    const visible = rows.filter((r) => rowPasses(r, source));
    visibleRows.push(...visible);
    const dismissedHere = rows.filter((r) => !r._resolved && state.dismissed.has(r.id)).length;
    if (!visible.length && !dismissedHere && (state.filters.search || state.filters.group !== "all" ||
        state.filters.severity !== "all" || state.filters.diff !== "all" || state.filters.source !== "all")) {
      continue;
    }
    anyVisible = anyVisible || visible.length > 0;
    cards.push(fileGroupHTML(source, rows, visible, dismissedHere));
  }
  filesEl.innerHTML = cards.join("");
  $("no-match").hidden = anyVisible;

  // dismiss bar
  const bar = $("dismiss-bar");
  if (state.dismissed.size) {
    bar.hidden = false;
    $("dismiss-count").textContent = `${state.dismissed.size} dismissed`;
    $("toggle-dismissed").textContent = state.showDismissed ? "Hide dismissed" : "Show dismissed";
  } else {
    bar.hidden = true;
  }

  $("export-json").disabled = !!state.historyView || !state.jobId;
  $("export-csv").disabled = !!state.historyView || !state.jobId;

  // interactions
  filesEl.querySelectorAll(".file-head").forEach((el) => {
    el.addEventListener("click", () => {
      const rid = el.dataset.rid;
      if (state.collapsed.has(rid)) state.collapsed.delete(rid);
      else state.collapsed.add(rid);
      state.renderToken = "";
      render();
    });
  });
  filesEl.querySelectorAll(".finding-row").forEach((el) => {
    el.addEventListener("click", () => toggleExpand(el.dataset.key));
  });
  filesEl.querySelectorAll(".copy-btn").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      copyText(el.dataset.copy || "", el, "Copy value");
    });
  });
  filesEl.querySelectorAll(".dismiss-btn").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      toggleDismiss(el.dataset.id);
    });
  });
  filesEl.querySelectorAll(".show-more").forEach((el) => {
    el.addEventListener("click", () => {
      const rid = el.dataset.rid;
      state.pagesShown[rid] = (state.pagesShown[rid] || 1) + 1;
      state.renderToken = "";
      render();
    });
  });
  state.lastVisibleRows = visibleRows;
}

function fileRiskRank(source) {
  let best = -1;
  for (const f of source.findings || []) best = Math.max(best, SEV_RANK[f.severity] ?? 0);
  return best;
}

function fileGroupHTML(source, rows, visible, dismissedHere) {
  const rid = source.id;
  const collapsed = state.collapsed.has(rid);
  const topSev = SEV_ORDER.find((s) => visible.some((r) => !r._resolved && r.severity === s));
  const tags = [];
  if (topSev) tags.push(`<span class="tag sev-${topSev}">${topSev}</span>`);
  if (source.minified) tags.push(`<span class="tag">minified</span>`);
  if (source.history) tags.push(`<span class="tag">snapshot</span>`);
  const diff = diffInfoFor(source);
  if (diff && !diff.isFirstScan) {
    if ((diff.new || []).length) tags.push(`<span class="tag diff-new">${diff.new.length} new</span>`);
    if ((diff.gone || []).length) tags.push(`<span class="tag diff-resolved">${diff.gone.length} resolved</span>`);
  }
  const n = visible.length;
  const shownCount = Math.min(n, (state.pagesShown[rid] || 1) * FINDINGS_PER_PAGE);
  const items = visible.slice(0, shownCount).map((row) => findingHTML(row)).join("");
  const more = n > shownCount
    ? `<button class="show-more" type="button" data-rid="${esc(rid)}">Show ${n - shownCount} more findings</button>` : "";
  const trunc = source.summary && source.summary.truncated
    ? Object.entries(source.summary.truncated).map(([c, count]) => `${count} more ${c}`).join(", ") : "";
  const truncNote = trunc ? `<div class="cap-note">Capped at ${n} shown, ${esc(trunc)} not shown.</div>` : "";
  const dismissedNote = dismissedHere && !state.showDismissed
    ? `<div class="cap-note">${dismissedHere} dismissed hidden.</div>` : "";
  const errNote = source.status === "failed"
    ? `<div class="file-error">Failed: ${esc(source.error || "unknown error")}</div>` : "";
  const emptyNote = !n && !dismissedHere
    ? `<div class="file-empty">No findings in this source.</div>` : "";
  const diffNote = source.history && diff && !diff.isFirstScan
    ? `<div class="cap-note">Compared with the current live scan: ${(diff.new || []).length} new since this snapshot, ${(diff.gone || []).length} resolved since this snapshot.</div>` : "";

  return `<section class="file-group${collapsed ? " collapsed" : ""}" data-rid="${esc(rid)}">
    <button class="file-head" type="button" data-rid="${esc(rid)}" aria-expanded="${!collapsed}">
      <span class="file-name">${esc(source.name || source.origin || rid)}</span>
      <span class="file-tags">${tags.join("")}</span>
      <span class="file-meta">${n} finding${n === 1 ? "" : "s"}</span>
    </button>
    <div class="file-body">
      ${errNote}${diffNote}${items}${emptyNote}${dismissedNote}${truncNote}${more}
    </div>
  </section>`;
}

function highlightSnippet(snippet, value) {
  const escapedSnippet = esc(snippet);
  const needle = String(value || "").replace(/\.\.\.$/, "");
  if (needle.length < 4) return escapedSnippet;
  const escapedNeedle = esc(needle);
  const idx = escapedSnippet.indexOf(escapedNeedle);
  if (idx < 0) return escapedSnippet;
  return escapedSnippet.slice(0, idx) + "<mark>" + escapedNeedle + "</mark>" +
    escapedSnippet.slice(idx + escapedNeedle.length);
}

function findingHTML(row) {
  const key = row._key;
  const open = state.expanded.has(key);
  const dismissed = !row._resolved && state.dismissed.has(row.id);
  const sev = row.severity || "info";
  const conf = row.confidence || "";
  const confCls = conf === "high" ? "conf-high" : conf === "low" ? "conf-low" : "";
  const statusTag = row._status === "new" ? `<span class="tag diff-new">new</span>` :
    row._status === "resolved" ? `<span class="tag diff-resolved">resolved</span>` : "";
  const snippet = row.snippet ? `<pre class="f-code">${highlightSnippet(row.snippet, row.value)}</pre>` : "";
  const detail = open ? `
    <div class="f-detail">
      ${row.note ? `<p class="f-note">${esc(row.note)}</p>` : ""}
      ${snippet}
      <div class="f-actions">
        <button class="btn ghost small copy-btn" type="button" data-copy="${esc(row.value || "")}">Copy value</button>
        ${row._resolved ? "" : `<button class="btn ghost small dismiss-btn" type="button" data-id="${esc(row.id)}">${dismissed ? "Restore" : "Dismiss"}</button>`}
      </div>
    </div>` : "";
  return `<article class="finding${open ? " is-open" : ""}${dismissed ? " is-dismissed" : ""}${row._resolved ? " is-resolved" : ""}" data-sev="${esc(sev)}">
    <button class="finding-row" type="button" data-key="${esc(key)}" aria-expanded="${open}">
      <span class="tag sev-${esc(sev)}">${esc(sev)}</span>
      <span class="f-main">
        <span class="f-title-line">
          <span class="f-title">${esc(row.title || row.type || "finding")}</span>
          ${conf ? `<span class="tag ${confCls}">${esc(conf)} confidence</span>` : ""}
          ${statusTag}
        </span>
        ${row.value ? `<span class="f-value">${esc(row.value)}</span>` : ""}
      </span>
      <span class="f-meta">line ${esc(row.line)}${row.column ? ":" + esc(row.column) : ""}</span>
    </button>
    ${detail}
  </article>`;
}

function toggleExpand(key) {
  if (state.expanded.has(key)) state.expanded.delete(key);
  else state.expanded.add(key);
  state.renderToken = "";
  render();
}

function toggleDismiss(id) {
  if (state.dismissed.has(id)) state.dismissed.delete(id);
  else state.dismissed.add(id);
  state.renderToken = "";
  render();
}

function copyText(text, button, label) {
  const done = () => {
    if (!button) return;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = label; }, 1200);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  } else {
    fallbackCopy(text, done);
  }
}

function fallbackCopy(text, done) {
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  try { document.execCommand("copy"); } catch (err) { /* clipboard unavailable */ }
  area.remove();
  done();
}

/* ---------------- filters ---------------- */

$("sev-filter").addEventListener("change", (e) => {
  state.filters.severity = e.target.value;
  writeFiltersToURL();
  state.renderToken = "";
  render();
});

let searchTimer = null;
$("search").addEventListener("input", (e) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.filters.search = e.target.value;
    writeFiltersToURL();
    state.renderToken = "";
    render();
  }, 150);
});

$("file-filter").addEventListener("change", (e) => {
  state.filters.source = e.target.value;
  writeFiltersToURL();
  state.renderToken = "";
  render();
});

$("diff-filter").addEventListener("change", (e) => {
  state.filters.diff = e.target.value;
  writeFiltersToURL();
  state.renderToken = "";
  render();
});

$("toggle-dismissed").addEventListener("click", () => {
  state.showDismissed = !state.showDismissed;
  state.renderToken = "";
  render();
});
$("restore-dismissed").addEventListener("click", () => {
  state.dismissed = new Set();
  state.showDismissed = false;
  state.renderToken = "";
  render();
});

/* ---------------- export / copy ---------------- */

$("copy-values").addEventListener("click", () => {
  const seen = new Set();
  const values = [];
  for (const row of state.lastVisibleRows || []) {
    if (row._resolved) continue;
    if (!row.value || seen.has(row.value)) continue;
    seen.add(row.value);
    values.push(row.value);
  }
  if (!values.length) {
    const btn = $("copy-values");
    btn.textContent = "No values";
    setTimeout(() => { btn.textContent = "Copy values"; }, 1200);
    return;
  }
  copyText(values.join("\n"), $("copy-values"), "Copy values");
});

$("export-json").addEventListener("click", () => exportResults("json"));
$("export-csv").addEventListener("click", () => exportResults("csv"));

function exportResults(format) {
  if (!state.jobId) return;
  const a = document.createElement("a");
  a.href = `/api/jobs/${encodeURIComponent(state.jobId)}/export?format=${format}`;
  a.download = `peelr-${state.jobId}.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
}

/* ---------------- history ---------------- */

$("history-btn").addEventListener("click", openHistory);
$("empty-history").addEventListener("click", openHistory);
$("history-close").addEventListener("click", closeHistory);
$("history-overlay").addEventListener("click", (e) => {
  if (e.target === $("history-overlay")) closeHistory();
});
$("back-to-scan").addEventListener("click", () => {
  state.historyView = null;
  state.renderToken = "";
  render();
  if (state.job && state.job.status !== "completed" && state.job.status !== "failed" && state.jobId) {
    startPolling();
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("history-overlay").hidden) closeHistory();
});

async function openHistory() {
  $("history-overlay").hidden = false;
  const list = $("history-list");
  list.innerHTML = `<p class="history-empty">Loading saved scans…</p>`;
  try {
    const res = await fetch("/api/history");
    if (!res.ok) throw new Error("history request failed");
    const records = await res.json();
    state.historyRecords = Array.isArray(records) ? records : [];
    if (!state.historyRecords.length) {
      list.innerHTML = `<p class="history-empty">No scans saved yet. Run a scan and it will appear here.</p>`;
      return;
    }
    list.innerHTML = state.historyRecords.map((rec, idx) => {
      const findings = rec.findings || [];
      const top = SEV_ORDER.find((s) => findings.some((f) => f.severity === s));
      const meta = [
        rec.scanned_at || "unknown time",
        `${findings.length} finding${findings.length === 1 ? "" : "s"}`,
        top ? `top severity ${top}` : "clean",
      ].join(", ");
      return `<button class="history-item" type="button" data-idx="${idx}">
        <span class="h-name">${esc(rec.name || rec.source_id)}</span>
        <span class="h-meta">${esc(meta)}</span>
      </button>`;
    }).join("");
    list.querySelectorAll(".history-item").forEach((el) => {
      el.addEventListener("click", () => {
        const rec = state.historyRecords[Number(el.dataset.idx)];
        if (rec) viewHistory(rec);
      });
    });
  } catch (err) {
    list.innerHTML = `<p class="history-empty">Could not load history from the local server.</p>`;
  }
}

function viewHistory(rec) {
  state.historyView = rec;
  state.collapsed = new Set();
  state.expanded = new Set();
  state.dismissed = new Set();
  state.showDismissed = false;
  state.pagesShown = {};
  state.filters = { group: "all", severity: "all", search: "", source: "all", diff: "all" };
  $("search").value = "";
  $("sev-filter").value = "all";
  $("diff-filter").value = "all";
  writeFiltersToURL();
  closeHistory();
  state.renderToken = "";
  render();
}

function closeHistory() { $("history-overlay").hidden = true; }

/* ---------------- init ---------------- */

readFiltersFromURL();
writeFiltersToURL();
render();
