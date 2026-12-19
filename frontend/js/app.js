// ChronoTrace Main Application Controller

import { api } from "./api.js";
import { bindVizInteractions } from "./charts.js";
import { esc, scoreTier, toast } from "./utils.js";
import {
  renderBriefView,
  renderGraphView,
  renderMapView,
  renderOverview,
  renderPhysicsView,
  renderTimelineView,
  renderVaultView,
} from "./views.js";

const state = {
  cases: [],
  activeCaseId: null,
  analysis: null,
  activeTab: "overview",
  params: {
    max_plausible_mph: 65,
    clock_tolerance_min: 2,
    alibi_window_min: 120,
  },
  vaultFilters: {
    search: "",
    source: "ALL",
    flaggedOnly: false,
  },
  selectedFiles: [],
  playback: {
    open: false,
    playing: false,
    index: 0,
    timer: null,
  },
};

function qs(sel) {
  return document.querySelector(sel);
}

async function init() {
  bindStaticControls();
  try {
    const health = await api.health();
    qs("#engine-status").textContent = health.gemini_enabled
      ? "Gemini + Physics + Graph Live"
      : "Physics + NLP + Graph Live";
    await loadCases();
  } catch (err) {
    qs("#view-root").innerHTML = `<div class="empty-state">Failed to connect to backend: ${esc(err.message)}</div>`;
    toast(`Backend connection failed: ${err.message}`, "error");
  }
}

async function loadCases(selectId = null) {
  const { cases } = await api.listCases();
  state.cases = cases;
  renderCaseList();
  const target = selectId || state.activeCaseId || (cases[0] && cases[0].id);
  if (target) {
    await selectCase(target);
  }
}

function renderCaseList() {
  const el = qs("#case-list");
  el.innerHTML = state.cases
    .map((c) => {
      const tier = scoreTier(c.credibility_score);
      return `
        <button class="case-card-item ${c.id === state.activeCaseId ? "active" : ""}" data-case-id="${esc(c.id)}">
          <div class="cc-top">
            <span class="cc-code">${esc(c.code)}</span>
            <span class="cc-score ${tier}">${c.credibility_score}/100</span>
          </div>
          <div class="cc-title">${esc(c.title)}</div>
          <div class="cc-meta">
            <span>${esc(c.suspect_name)}</span>
            <span class="mono">${c.contradiction_count} ⚡</span>
          </div>
        </button>
      `;
    })
    .join("");

  el.querySelectorAll("[data-case-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectCase(btn.getAttribute("data-case-id")));
  });
}

async function selectCase(caseId) {
  stopPlayback();
  state.activeCaseId = caseId;
  state.playback.index = 0;
  renderCaseList();
  await refreshAnalysis();
}

async function refreshAnalysis() {
  if (!state.activeCaseId) return;
  try {
    state.analysis = await api.analyzeCase(state.activeCaseId, state.params);
    // Sync sidebar card badge scores
    const c = state.cases.find((x) => x.id === state.activeCaseId);
    if (c) {
      c.credibility_score = state.analysis.metrics.credibility_score;
      c.contradiction_count = state.analysis.metrics.total_contradictions;
      c.event_count = state.analysis.metrics.total_events;
      renderCaseList();
    }
    updateHeader();
    renderActiveView();
    if (state.playback.open) updatePlaybackUI();
  } catch (err) {
    toast(err.message, "error");
  }
}

function updateHeader() {
  if (!state.analysis) return;
  const { case: caze, metrics } = state.analysis;
  qs("#hdr-case-code").textContent = caze.code;
  const vPill = qs("#hdr-verdict-pill");
  vPill.textContent = metrics.verdict;
  vPill.className = `verdict-pill ${metrics.credibility_score >= 72 ? "good" : metrics.credibility_score >= 40 ? "mid" : ""}`;
  qs("#hdr-case-title").textContent = caze.title;
  qs("#hdr-case-meta").innerHTML =
    `Suspect: <strong>${esc(caze.suspect_name)}</strong> · Baseline: ${esc(caze.home_location)} · ` +
    `${esc(caze.summary)}`;
}

function renderActiveView() {
  if (!state.analysis) return;
  const root = qs("#view-root");
  const activeEventId =
    state.playback.open && state.analysis.events[state.playback.index]
      ? state.analysis.events[state.playback.index].id
      : null;

  const opts = { activeEventId };
  switch (state.activeTab) {
    case "timeline":
      root.innerHTML = renderTimelineView(state.analysis, opts);
      break;
    case "map":
      root.innerHTML = renderMapView(state.analysis, opts);
      break;
    case "physics":
      root.innerHTML = renderPhysicsView(state.analysis);
      break;
    case "graph":
      root.innerHTML = renderGraphView(state.analysis);
      break;
    case "vault":
      root.innerHTML = renderVaultView(state.analysis, state.vaultFilters);
      break;
    case "brief":
      root.innerHTML = renderBriefView(state.analysis);
      break;
    default:
      root.innerHTML = renderOverview(state.analysis, opts);
  }

  bindVizInteractions(root, state.analysis, openEventDrawer);
  bindDynamicViewEvents(root);
}

function bindDynamicViewEvents(root) {
  root.querySelectorAll("[data-goto-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-goto-tab")));
  });

  root.querySelectorAll("[data-delete-event]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const evId = btn.getAttribute("data-delete-event");
      try {
        await api.deleteEvent(state.activeCaseId, evId);
        toast("Evidence item removed and logged to custody audit.", "success");
        await refreshAnalysis();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  });

  const search = root.querySelector("#vault-search");
  if (search) {
    search.addEventListener("input", () => {
      state.vaultFilters.search = search.value;
      const pos = search.selectionStart;
      renderActiveView();
      const next = qs("#vault-search");
      if (next) {
        next.focus();
        next.setSelectionRange(pos, pos);
      }
    });
  }

  root.querySelectorAll(".vault-src-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.vaultFilters.source = chip.getAttribute("data-src");
      renderActiveView();
    });
  });

  const flagToggle = root.querySelector("#vault-flagged-toggle");
  if (flagToggle) {
    flagToggle.addEventListener("click", () => {
      state.vaultFilters.flaggedOnly = !state.vaultFilters.flaggedOnly;
      renderActiveView();
    });
  }

  const printBtn = root.querySelector("#brief-open-print");
  if (printBtn) {
    printBtn.addEventListener("click", () =>
      window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/export/html`, "_blank")
    );
  }

  const noteForm = root.querySelector("#form-note");
  if (noteForm) {
    noteForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(noteForm);
      try {
        await api.addNote(state.activeCaseId, {
          body: fd.get("body"),
          severity: fd.get("severity"),
          author: fd.get("author"),
        });
        toast("Investigator note added to case ledger.", "success");
        await refreshAnalysis();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }
}

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll("#nav-tabs .nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-tab") === tab);
  });
  renderActiveView();
}

function openEventDrawer(eventId) {
  if (!state.analysis) return;
  const ev = state.analysis.events.find((e) => e.id === eventId);
  if (!ev) return;

  const badge = qs("#drawer-source-badge");
  badge.textContent = ev.source_type;
  badge.className = `src-badge src-${ev.source_type}`;
  qs("#drawer-title").textContent = ev.title;

  const related = state.analysis.contradictions.filter(
    (c) => c.event_a.id === ev.id || c.event_b.id === ev.id
  );
  const metaJson = Object.keys(ev.metadata || {}).length
    ? `<pre class="mono" style="margin:0;white-space:pre-wrap;font-size:11px;color:#cbd5e1;">${esc(JSON.stringify(ev.metadata, null, 2))}</pre>`
    : `<span class="muted">No extended metadata</span>`;

  qs("#drawer-body").innerHTML = `
    <div class="kv"><span>Timestamp</span><strong class="mono">${esc(ev.timestamp)} (${esc(ev.clock_label)})</strong></div>
    <div class="kv"><span>Content / Log Payload</span><div>${esc(ev.content)}</div></div>
    <div class="kv"><span>Location &amp; Coordinates</span>
      <div>${esc(ev.location_name || "Unlocated")}</div>
      ${ev.lat != null ? `<div class="mono" style="color:var(--cyan);font-size:11px;">${ev.lat.toFixed(5)}, ${ev.lon.toFixed(5)} (${ev.distance_from_home_miles?.toFixed(2) ?? "—"} mi from baseline)</div>` : ""}
    </div>
    <div class="kv"><span>Reliability &amp; Source File</span>
      <div>${esc(ev.reliability_tier)} · Confidence ${Math.round(ev.confidence * 100)}%</div>
      <div class="mono muted">${esc(ev.source_file || "manual")}</div>
    </div>
    <div class="kv"><span>Chain-of-Custody SHA-256</span><div class="mono" style="word-break:break-all;font-size:10.5px;color:var(--cyan);">${esc(ev.sha256_hash)}</div></div>
    <div class="kv"><span>Extracted Metadata</span>${metaJson}</div>
    ${
      related.length
        ? `<div class="kv" style="border-color:rgba(239,68,68,0.45);background:rgba(239,68,68,0.08);">
             <span style="color:#fca5a5;">Linked Contradictions (${related.length})</span>
             ${related.map((r) => `<div style="margin-top:4px;"><strong>[${esc(r.severity)}]</strong> ${esc(r.headline)}</div>`).join("")}
           </div>`
        : ""
    }
    <button class="btn btn-danger" id="drawer-delete-btn">Delete Evidence Item</button>
  `;

  qs("#drawer-delete-btn").addEventListener("click", async () => {
    await api.deleteEvent(state.activeCaseId, ev.id);
    qs("#detail-drawer").classList.add("hidden");
    toast("Evidence deleted.", "success");
    await refreshAnalysis();
  });

  qs("#detail-drawer").classList.remove("hidden");
}

/* PLAYBACK RECONSTRUCTION ENGINE */
function startPlayback() {
  if (!state.analysis || !state.analysis.events.length) return;
  state.playback.open = true;
  state.playback.playing = true;
  qs("#playback-bar").classList.remove("hidden");
  qs("#pb-toggle").textContent = "❚❚";
  updatePlaybackUI();
  clearInterval(state.playback.timer);
  state.playback.timer = setInterval(() => {
    if (!state.playback.playing || !state.analysis) return;
    state.playback.index = (state.playback.index + 1) % state.analysis.events.length;
    updatePlaybackUI();
    renderActiveView();
  }, 1900);
}

function stopPlayback() {
  clearInterval(state.playback.timer);
  state.playback.playing = false;
  state.playback.open = false;
  qs("#playback-bar")?.classList.add("hidden");
}

function updatePlaybackUI() {
  const evs = state.analysis?.events || [];
  if (!evs.length) return;
  const slider = qs("#pb-slider");
  slider.max = String(Math.max(0, evs.length - 1));
  slider.value = String(state.playback.index);
  const ev = evs[state.playback.index];
  qs("#pb-time").textContent = ev.clock_label;
  const flagged = state.analysis.metrics.flagged_event_ids.includes(ev.id);
  qs("#pb-caption").innerHTML = `${flagged ? `<strong style="color:#fca5a5;">[CONTRADICTION] </strong>` : ""}<strong>${esc(ev.source_type)}</strong>: ${esc(ev.title)} — ${esc(ev.content.slice(0, 90))}`;
}

/* STATIC CONTROL WIRING */
function bindStaticControls() {
  document.querySelectorAll("#nav-tabs .nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  });

  // Physics sliders with debounce
  let sliderTimer = null;
  const wireSlider = (id, lblId, key, suffix) => {
    const input = qs(id);
    const lbl = qs(lblId);
    input.addEventListener("input", () => {
      const val = Number(input.value);
      state.params[key] = val;
      lbl.textContent = `${val} ${suffix}`;
      clearTimeout(sliderTimer);
      sliderTimer = setTimeout(refreshAnalysis, 160);
    });
  };
  wireSlider("#ctrl-speed", "#lbl-speed", "max_plausible_mph", "mph");
  wireSlider("#ctrl-tolerance", "#lbl-tolerance", "clock_tolerance_min", "min");
  wireSlider("#ctrl-window", "#lbl-window", "alibi_window_min", "min");

  // Exports
  qs("#btn-export-html").addEventListener("click", () =>
    window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/export/html`, "_blank")
  );
  qs("#btn-export-json").addEventListener("click", () =>
    window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/export/json`, "_blank")
  );
  qs("#btn-export-csv").addEventListener("click", () =>
    window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/export/csv`, "_blank")
  );

  // Playback buttons
  qs("#btn-play-recon").addEventListener("click", () => {
    if (state.playback.open) {
      stopPlayback();
      renderActiveView();
    } else {
      startPlayback();
      renderActiveView();
    }
  });
  qs("#pb-toggle").addEventListener("click", () => {
    state.playback.playing = !state.playback.playing;
    qs("#pb-toggle").textContent = state.playback.playing ? "❚❚" : "▶";
  });
  qs("#pb-prev").addEventListener("click", () => {
    const n = state.analysis?.events.length || 1;
    state.playback.index = (state.playback.index - 1 + n) % n;
    updatePlaybackUI();
    renderActiveView();
  });
  qs("#pb-next").addEventListener("click", () => {
    const n = state.analysis?.events.length || 1;
    state.playback.index = (state.playback.index + 1) % n;
    updatePlaybackUI();
    renderActiveView();
  });
  qs("#pb-slider").addEventListener("input", (e) => {
    state.playback.index = Number(e.target.value);
    updatePlaybackUI();
    renderActiveView();
  });
  qs("#pb-close").addEventListener("click", () => {
    stopPlayback();
    renderActiveView();
  });

  // Modals open/close
  qs("#btn-upload").addEventListener("click", () => qs("#modal-upload").classList.remove("hidden"));
  qs("#btn-inject").addEventListener("click", () => qs("#modal-inject").classList.remove("hidden"));
  qs("#btn-new-case").addEventListener("click", () => qs("#modal-new-case").classList.remove("hidden"));
  qs("#drawer-close").addEventListener("click", () => qs("#detail-drawer").classList.add("hidden"));
  document.querySelectorAll(".modal-close").forEach((btn) => {
    btn.addEventListener("click", () => qs(`#${btn.getAttribute("data-close")}`).classList.add("hidden"));
  });

  // Drag & drop upload
  const dropzone = qs("#dropzone");
  const fileInput = qs("#file-input");
  const renderFileList = () => {
    qs("#file-list-preview").innerHTML = state.selectedFiles
      .map((f) => `<span class="src-badge src-WIFI">${esc(f.name)} (${Math.max(1, Math.round(f.size / 1024))} KB)</span>`)
      .join("");
  };
  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    state.selectedFiles = Array.from(e.dataTransfer.files || []);
    renderFileList();
  });
  fileInput.addEventListener("change", () => {
    state.selectedFiles = Array.from(fileInput.files || []);
    renderFileList();
  });

  qs("#btn-fill-sms").addEventListener("click", async () => {
    const s = await api.sampleEvidence();
    qs("#upload-raw-text").value = s.sms_example;
    qs("#upload-filename").value = "mixed_evidence.log";
  });
  qs("#btn-fill-jfk").addEventListener("click", async () => {
    const s = await api.sampleEvidence();
    qs("#upload-raw-text").value = s.json_example;
    qs("#upload-filename").value = "jfk_ap_ping.json";
  });

  qs("#btn-submit-upload").addEventListener("click", async () => {
    const rawText = qs("#upload-raw-text").value.trim();
    if (!state.selectedFiles.length && !rawText) {
      toast("Drop a file or paste evidence text first.", "error");
      return;
    }
    const fd = new FormData();
    state.selectedFiles.forEach((f) => fd.append("files", f));
    if (rawText) fd.append("raw_text", rawText);
    fd.append("source_type", qs("#upload-source-hint").value);
    fd.append("filename", qs("#upload-filename").value || "pasted_evidence.log");

    try {
      const res = await api.uploadEvidence(state.activeCaseId, fd);
      state.selectedFiles = [];
      fileInput.value = "";
      qs("#file-list-preview").innerHTML = "";
      qs("#upload-raw-text").value = "";
      qs("#modal-upload").classList.add("hidden");
      toast(`Ingested ${res.ingested_count} artifact(s) · ${res.analysis.metrics.total_contradictions} contradiction(s) detected!`, "success");
      await refreshAnalysis();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Preset landmark dropdown for Event Injector
  qs("#inject-preset").addEventListener("change", (e) => {
    if (!e.target.value) return;
    const [lat, lon, label] = e.target.value.split(",");
    qs("#inject-lat").value = lat;
    qs("#inject-lon").value = lon;
    qs('#form-inject [name="location_name"]').value = label;
  });

  qs("#form-inject").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      source_type: fd.get("source_type"),
      timestamp: fd.get("timestamp"),
      title: fd.get("title"),
      content: fd.get("content"),
      location_name: fd.get("location_name") || null,
      lat: fd.get("lat") ? Number(fd.get("lat")) : null,
      lon: fd.get("lon") ? Number(fd.get("lon")) : null,
      is_alibi_claim: fd.get("is_alibi_claim") === "on",
    };
    try {
      const res = await api.addEvent(state.activeCaseId, payload);
      qs("#modal-inject").classList.add("hidden");
      e.target.reset();
      toast(`Event injected! Contradictions now: ${res.analysis.metrics.total_contradictions}`, "success");
      await refreshAnalysis();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  qs("#form-new-case").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api.createCase({
        title: fd.get("title"),
        suspect_name: fd.get("suspect_name"),
        summary: fd.get("summary") || "",
        home_location: fd.get("home_location"),
        home_lat: Number(fd.get("home_lat")),
        home_lon: Number(fd.get("home_lon")),
      });
      qs("#modal-new-case").classList.add("hidden");
      e.target.reset();
      toast(`Case ${res.case.code} created! Upload evidence to start.`, "success");
      await loadCases(res.case.id);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Escape closes modals/drawer
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal-backdrop").forEach((m) => m.classList.add("hidden"));
      qs("#detail-drawer").classList.add("hidden");
    }
  });
}

init();
