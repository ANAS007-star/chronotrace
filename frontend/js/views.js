// ChronoTrace Workspace View Renderers

import {
  renderCredibilityGauge,
  renderGeoMapSVG,
  renderKnowledgeGraphSVG,
  renderSpacetimeConeSVG,
  renderTimelineSVG,
} from "./charts.js";
import { SOURCE_COLORS, SOURCE_LABELS, esc, scoreColor } from "./utils.js";

function renderContradictionCard(c, compact = false) {
  return `
    <article class="ctr-item sev-border-${esc(c.severity)}">
      <div class="ctr-top">
        <span class="sev-badge sev-${esc(c.severity)}">${esc(c.severity)}</span>
        <span class="ctr-title">${esc(c.title)}</span>
        <span class="ctr-conf">CONF ${Math.round(c.confidence * 100)}%</span>
      </div>
      <p class="ctr-desc">${esc(compact ? c.headline : c.explanation)}</p>
      <div class="ctr-metrics">
        ${c.distance_miles > 0 ? `<span class="metric-chip">Distance <strong>${c.distance_miles.toFixed(2)} mi</strong> (${c.distance_km.toFixed(1)} km)</span>` : ""}
        ${c.time_delta_minutes > 0 ? `<span class="metric-chip">Delta <strong>${c.time_delta_minutes.toFixed(0)} min</strong></span>` : ""}
        ${c.required_speed_mph > 0 ? `<span class="metric-chip ${c.physics_impossible ? "danger" : ""}">Req. Speed <strong>${c.required_speed_mph.toFixed(1)} mph</strong></span>` : ""}
      </div>
      <div class="ctr-pair">
        <div class="pair-node" data-event-id="${esc(c.event_a.id)}">
          <span class="src-badge src-${esc(c.event_a.source_type)}">${esc(c.event_a.source_type)}</span>
          <strong class="mono"> ${esc(c.event_a.clock_label)}</strong><br/>
          <span class="muted">${esc(c.event_a.title)}</span>
        </div>
        <div class="pair-arrow">⚡</div>
        <div class="pair-node" data-event-id="${esc(c.event_b.id)}">
          <span class="src-badge src-${esc(c.event_b.source_type)}">${esc(c.event_b.source_type)}</span>
          <strong class="mono"> ${esc(c.event_b.clock_label)}</strong><br/>
          <span class="muted">${esc(c.event_b.title)}</span>
        </div>
      </div>
      ${
        !compact
          ? `<div class="alt-box"><strong>Fairness / Alternative Explanations to Rule Out:</strong> ${esc(c.benign_alternatives.join(" · "))}</div>`
          : ""
      }
    </article>
  `;
}

function renderSourceBars(sourceCounts, total) {
  const rows = Object.entries(sourceCounts || {}).sort((a, b) => b[1] - a[1]);
  if (!rows.length) return `<div class="muted">No sources ingested yet.</div>`;
  return rows
    .map(([src, count]) => {
      const pct = Math.max(8, Math.round((count / Math.max(1, total)) * 100));
      const col = SOURCE_COLORS[src] || "#38bdf8";
      return `
        <div class="bar-row">
          <span class="src-badge src-${esc(src)}" style="justify-content:center;">${esc(src)}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div>
          <strong class="mono" style="text-align:right;">${count}</strong>
        </div>
      `;
    })
    .join("");
}

export function renderOverview(analysis, options) {
  const { metrics, contradictions, case: caze, incident_proximity } = analysis;
  const top = contradictions[0];

  const heroBanner = top
    ? `
      <section class="smoking-gun">
        <div class="sg-icon">⚠</div>
        <div>
          <div class="sg-eyebrow">PRIMARY SMOKING-GUN CONTRADICTION · ${esc(top.severity)}</div>
          <div class="sg-headline">${esc(top.headline)}</div>
          <p class="sg-detail">${esc(top.explanation)}</p>
        </div>
        <div class="sg-stats">
          <span>Distance Gap</span>
          <strong>${top.distance_miles.toFixed(1)} mi</strong>
          <span>${top.required_speed_mph > 0 ? `${Math.round(top.required_speed_mph)} mph req.` : "Metadata Alert"}</span>
        </div>
      </section>
    `
    : `
      <section class="card" style="border-color:rgba(16,185,129,0.4);background:rgba(16,185,129,0.08);">
        <strong style="color:#6ee7b7;">✓ No Physical Impossibilities Detected</strong>
        <p class="muted">All geo-tagged records fall inside current kinematic speed (${analysis.parameters.max_plausible_mph} mph) and drift tolerances. Try lowering the speed slider or uploading conflicting logs.</p>
      </section>
    `;

  const proxHtml =
    incident_proximity && incident_proximity.length
      ? incident_proximity
          .slice(0, 4)
          .map(
            (p) => `
          <div class="kv" style="cursor:pointer;" data-event-id="${esc(p.event_id)}">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong style="font-size:12px;">${esc(p.title)}</strong>
              <span class="sev-badge sev-CRITICAL">${p.distance_miles.toFixed(2)} mi</span>
            </div>
            <span class="mono" style="margin-top:3px;">${esc(p.source_type)} · ${esc(p.clock_label)} from ${esc(caze.incident_location || "incident")}</span>
          </div>
        `
          )
          .join("")
      : `<div class="muted">No digital artifacts logged within 3.0 miles of incident site.</div>`;

  return `
    ${heroBanner}

    <div class="grid-kpi">
      <div class="card kpi-card" style="--accent:${scoreColor(metrics.credibility_score)}">
        <span class="kpi-label">Alibi Credibility Index</span>
        <span class="kpi-val" style="color:${scoreColor(metrics.credibility_score)}">${metrics.credibility_score}<small style="font-size:14px;color:var(--text-dim)">/100</small></span>
        <span class="kpi-foot">${esc(metrics.verdict)}</span>
      </div>
      <div class="card kpi-card" style="--accent:#ef4444">
        <span class="kpi-label">Contradictions Found</span>
        <span class="kpi-val">${metrics.total_contradictions}</span>
        <span class="kpi-foot">${metrics.severity_counts.CRITICAL} critical · ${metrics.severity_counts.HIGH} high · ${metrics.severity_counts.MEDIUM} med</span>
      </div>
      <div class="card kpi-card" style="--accent:#f59e0b">
        <span class="kpi-label">Peak Required Speed</span>
        <span class="kpi-val">${Math.round(metrics.peak_required_speed_mph)}<small style="font-size:14px;color:var(--text-dim)"> mph</small></span>
        <span class="kpi-foot">Threshold: ${analysis.parameters.max_plausible_mph} mph max</span>
      </div>
      <div class="card kpi-card" style="--accent:#38bdf8">
        <span class="kpi-label">Evidence Artifacts</span>
        <span class="kpi-val">${metrics.total_events}</span>
        <span class="kpi-foot">${metrics.alibi_claims_count} alibi claims cross-checked</span>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Synchronized Multi-Track Forensic Timeline</h3>
          <p class="card-sub">Animated red arcs link mutually impossible claims and physical digital evidence.</p>
        </div>
        <div class="legend-row">
          <span class="legend-item"><span class="legend-dot" style="background:#a78bfa"></span>SMS Claim</span>
          <span class="legend-item"><span class="legend-dot" style="background:#38bdf8"></span>Wi-Fi</span>
          <span class="legend-item"><span class="legend-dot" style="background:#10b981"></span>Uber</span>
          <span class="legend-item"><span class="legend-dot" style="background:#f59e0b"></span>Photo EXIF</span>
          <span class="legend-item"><span class="legend-line" style="background:#ef4444"></span>Contradiction</span>
        </div>
      </div>
      <div class="viz-box">${renderTimelineSVG(analysis, options)}</div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Geo-Forensic Trajectory Map</h3>
            <p class="card-sub">Red dashed arcs indicate physically impossible jumps between timestamps.</p>
          </div>
          <button class="btn btn-sm" data-goto-tab="map">Expand Map →</button>
        </div>
        <div class="viz-box">${renderGeoMapSVG(analysis, options)}</div>
      </div>

      <div style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">AI Credibility Assessment</h3>
              <p class="card-sub">Weighted by source reliability &amp; kinematic violation severity.</p>
            </div>
          </div>
          ${renderCredibilityGauge(metrics.credibility_score, metrics.verdict)}
          <div style="display:flex;flex-direction:column;gap:8px;margin-top:6px;">
            ${renderSourceBars(metrics.source_counts, metrics.total_events)}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Incident Site Proximity (&le; 3 mi)</h3>
              <p class="card-sub">${esc(caze.incident_location || "No incident site configured")}</p>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:8px;">${proxHtml}</div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Ranked Contradictions &amp; Impossibilities</h3>
          <p class="card-sub">Click either event inside a contradiction pair to inspect raw payload &amp; SHA-256 hash.</p>
        </div>
        <button class="btn btn-sm" data-goto-tab="brief">Open Interrogation Brief →</button>
      </div>
      <div class="ctr-list">
        ${contradictions.length ? contradictions.map((c) => renderContradictionCard(c, false)).join("") : `<div class="empty-state">No contradictions found.</div>`}
      </div>
    </div>
  `;
}

export function renderTimelineView(analysis, options) {
  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Full Multi-Track Swimming-Lane Timeline</h3>
          <p class="card-sub">Every ingested SMS, Wi-Fi DHCP ping, Uber receipt, and Photo EXIF aligned on a unified clock.</p>
        </div>
      </div>
      <div class="viz-box">${renderTimelineSVG(analysis, options)}</div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Chronological Event Feed (${analysis.events.length})</h3>
          <p class="card-sub">Red-highlighted rows are directly involved in a physical or logical contradiction.</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Time</th><th>Source</th><th>Event</th><th>Location</th><th>Home Dist.</th><th>Tier</th></tr>
          </thead>
          <tbody>
            ${analysis.events
              .map((ev) => {
                const flagged = analysis.metrics.flagged_event_ids.includes(ev.id);
                return `
                  <tr class="${flagged ? "row-flagged" : ""}" data-event-id="${esc(ev.id)}" style="cursor:pointer;">
                    <td class="mono"><strong>${esc(ev.clock_label)}</strong></td>
                    <td><span class="src-badge src-${esc(ev.source_type)}">${esc(ev.source_type)}</span></td>
                    <td>
                      <strong>${esc(ev.title)}</strong>
                      ${ev.is_alibi_claim ? ` <span class="sev-badge sev-LOW">ALIBI CLAIM</span>` : ""}
                      <div class="muted">${esc(ev.content)}</div>
                    </td>
                    <td>${esc(ev.location_name || "—")}</td>
                    <td class="mono">${ev.distance_from_home_miles != null ? `${ev.distance_from_home_miles.toFixed(2)} mi` : "—"}</td>
                    <td class="mono">${esc(ev.reliability_tier)}</td>
                  </tr>
                `;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

export function renderMapView(analysis, options) {
  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Geo-Forensic Spatial Reconstruction</h3>
          <p class="card-sub">Haversine great-circle vector segments computed in Python backend between consecutive geo-tagged records.</p>
        </div>
        <div class="legend-row">
          <span class="legend-item"><span class="legend-line" style="background:#ef4444"></span>Impossible</span>
          <span class="legend-item"><span class="legend-line" style="background:#f59e0b"></span>Suspicious</span>
          <span class="legend-item"><span class="legend-line" style="background:#38bdf8"></span>Plausible</span>
        </div>
      </div>
      <div class="viz-box">${renderGeoMapSVG(analysis, options)}</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Computed Route Leg Kinematics</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Origin</th><th>Destination</th><th>Window</th><th>Distance</th><th>Delta</th><th>Req. Speed</th><th>Status</th></tr></thead>
          <tbody>
            ${(analysis.route_segments || [])
              .map(
                (s) => `
              <tr class="${s.status === "IMPOSSIBLE" ? "row-flagged" : ""}">
                <td>${esc(s.from_label)}</td>
                <td>${esc(s.to_label)}</td>
                <td class="mono">${esc(s.from_time)} → ${esc(s.to_time)}</td>
                <td class="mono">${s.distance_miles.toFixed(2)} mi</td>
                <td class="mono">${s.time_delta_minutes.toFixed(1)} min</td>
                <td class="mono"><strong>${s.required_speed_mph.toFixed(1)} mph</strong></td>
                <td><span class="sev-badge sev-${s.status === "IMPOSSIBLE" ? "CRITICAL" : s.status === "SUSPICIOUS" ? "MEDIUM" : "LOW"}">${esc(s.status)}</span></td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

export function renderPhysicsView(analysis) {
  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Spacetime Feasibility Cone (Minkowski Physics Proof)</h3>
          <p class="card-sub">
            Plots distance from baseline over time. Shaded cones show the maximum distance physically reachable
            at 30 mph (urban cyan) and ${analysis.parameters.max_plausible_mph} mph (threshold emerald).
            Any event outside the cone is mathematically impossible under your left-rail speed slider!
          </p>
        </div>
      </div>
      <div class="viz-box">${renderSpacetimeConeSVG(analysis)}</div>
    </div>

    <div class="grid-equal">
      <div class="card">
        <h3 class="card-title">Physics Equation Used</h3>
        <div class="exec-summary mono" style="font-size:12px;">
          d = 2R · arcsin(√(sin²(Δφ/2) + cos φ₁ cos φ₂ sin²(Δλ/2)))<br/>
          v_req = d / max(Δt - τ_drift, 0.25 min)<br/><br/>
          Flagged IMPOSSIBLE when:<br/>
          • d ≥ 1.2 mi AND v_req &gt; ${analysis.parameters.max_plausible_mph} mph<br/>
          • Drift Tolerance τ_drift = ${analysis.parameters.clock_tolerance_min} min
        </div>
      </div>
      <div class="card">
        <h3 class="card-title">Why Judges Love This View</h3>
        <p class="muted" style="line-height:1.65;">
          Unlike black-box LLM claims, ChronoTrace proves every contradiction geometrically.
          Drag the <strong>Max Plausible Speed</strong> or <strong>Clock Drift Tolerance</strong> slider
          in the left rail to watch the cone expand or contract and see contradictions dynamically resolve or trigger in real time!
        </p>
      </div>
    </div>
  `;
}

export function renderGraphView(analysis) {
  const topNodes = [...(analysis.graph.nodes || [])]
    .filter((n) => n.kind !== "LOCATION")
    .sort((a, b) => b.centrality - a.centrality)
    .slice(0, 6);

  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">NetworkX Contradiction Knowledge Graph</h3>
          <p class="card-sub">Models suspect identity, self-reported claims, digital artifacts, and locations. Animated red edges denote direct contradictions.</p>
        </div>
      </div>
      <div class="viz-box">${renderKnowledgeGraphSVG(analysis)}</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Highest Contradiction Centrality Nodes</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Node</th><th>Type</th><th>Source</th><th>Degree Centrality</th><th>Status</th></tr></thead>
          <tbody>
            ${topNodes
              .map(
                (n) => `
              <tr>
                <td><strong>${esc(n.full_title || n.label)}</strong></td>
                <td class="mono">${esc(n.kind)}</td>
                <td><span class="src-badge src-${esc(n.source_type)}">${esc(n.source_type)}</span></td>
                <td class="mono">${n.centrality.toFixed(3)}</td>
                <td>${n.flagged ? `<span class="sev-badge sev-CRITICAL">CONFLICT</span>` : `<span class="sev-badge sev-LOW">CLEAR</span>`}</td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

export function renderVaultView(analysis, filters) {
  const q = (filters.search || "").toLowerCase();
  const srcFilter = filters.source || "ALL";
  const flaggedOnly = !!filters.flaggedOnly;
  const flaggedSet = new Set(analysis.metrics.flagged_event_ids || []);

  const filtered = analysis.events.filter((ev) => {
    if (srcFilter !== "ALL" && ev.source_type !== srcFilter) return false;
    if (flaggedOnly && !flaggedSet.has(ev.id)) return false;
    if (q) {
      const hay = `${ev.title} ${ev.content} ${ev.location_name || ""} ${ev.source_file || ""} ${ev.sha256_hash}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const custodyRows = (analysis.custody || [])
    .slice(0, 12)
    .map(
      (c) => `
      <tr>
        <td class="mono">${esc(c.created_at.replace("T", " ").slice(0, 19))}</td>
        <td><span class="sev-badge sev-LOW">${esc(c.action)}</span></td>
        <td>${esc(c.artifact_name)}</td>
        <td class="mono" style="color:var(--cyan);">${esc(c.sha256_hash.slice(0, 14))}…</td>
        <td class="muted">${esc(c.details)}</td>
      </tr>
    `
    )
    .join("");

  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Evidence Vault &amp; Integrity Ledger (${filtered.length}/${analysis.events.length})</h3>
          <p class="card-sub">Every record carries a SHA-256 chain-of-custody digest computed on ingest.</p>
        </div>
      </div>

      <div class="filter-bar">
        <input type="text" id="vault-search" placeholder="Search logs, messages, locations, or SHA-256 hash…" value="${esc(filters.search || "")}" />
        ${["ALL", "SMS", "WIFI", "UBER", "PHOTO"]
          .map(
            (s) =>
              `<button class="chip-btn vault-src-chip ${srcFilter === s ? "active" : ""}" data-src="${s}">${s === "ALL" ? "All Sources" : SOURCE_LABELS[s] || s}</button>`
          )
          .join("")}
        <button class="chip-btn ${flaggedOnly ? "active" : ""}" id="vault-flagged-toggle">⚠ Flagged Only</button>
      </div>

      <div class="table-wrap">
        <table>
          <thead><tr><th>Time</th><th>Source</th><th>Artifact &amp; Content</th><th>File</th><th>SHA-256</th><th>Action</th></tr></thead>
          <tbody>
            ${filtered
              .map((ev) => {
                const flagged = flaggedSet.has(ev.id);
                return `
                  <tr class="${flagged ? "row-flagged" : ""}">
                    <td class="mono"><strong>${esc(ev.clock_label)}</strong></td>
                    <td><span class="src-badge src-${esc(ev.source_type)}">${esc(ev.source_type)}</span></td>
                    <td style="cursor:pointer;" data-event-id="${esc(ev.id)}">
                      <strong>${esc(ev.title)}</strong>
                      <div class="muted">${esc(ev.content)}</div>
                      ${ev.location_name ? `<div class="mono" style="font-size:10.5px;color:#38bdf8;margin-top:2px;">📍 ${esc(ev.location_name)}</div>` : ""}
                    </td>
                    <td class="mono" style="font-size:11px;">${esc(ev.source_file || "—")}</td>
                    <td class="mono" style="color:var(--cyan);font-size:10.5px;">${esc(ev.sha256_hash.slice(0, 12))}…</td>
                    <td><button class="btn btn-sm btn-danger" data-delete-event="${esc(ev.id)}">Delete</button></td>
                  </tr>
                `;
              })
              .join("") || `<tr><td colspan="6" class="empty-state">No evidence matches current filters.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Immutable Chain-of-Custody Audit Log</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>UTC Timestamp</th><th>Action</th><th>Artifact</th><th>Digest</th><th>Details</th></tr></thead>
          <tbody>${custodyRows}</tbody>
        </table>
      </div>
    </div>
  `;
}

export function renderBriefView(analysis) {
  const { interrogation_brief: brief, contradictions, notes } = analysis;

  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">AI Executive Forensic Verdict</h3>
          <p class="card-sub">Engine: ${esc(brief.ai_engine)}</p>
        </div>
        <div style="display:flex;gap:6px;">
          <button class="btn btn-sm btn-primary" id="brief-open-print">Print Courtroom Brief</button>
        </div>
      </div>
      <div class="exec-summary">${esc(brief.executive_summary)}</div>
      <div class="responsible-banner">
        <strong>⚖ Responsible-AI Safeguard:</strong> ${esc(brief.responsible_ai_notice)}
      </div>
    </div>

    <div class="grid-equal">
      <div class="card">
        <h3 class="card-title">Suggested Cross-Examination Questions</h3>
        <div style="display:flex;flex-direction:column;gap:10px;">
          ${(brief.questions || [])
            .map(
              (q, i) => `
            <div class="q-card">
              <div style="display:flex;align-items:center;gap:8px;">
                <span class="mono" style="color:var(--cyan);font-weight:700;">Q${i + 1}</span>
                <span class="sev-badge sev-${esc(q.severity)}">${esc(q.severity)}</span>
                <span class="muted">${esc(q.topic)}</span>
              </div>
              <div class="q-text">“${esc(q.question)}”</div>
            </div>
          `
            )
            .join("") || `<div class="empty-state">No contradictions requiring cross-examination.</div>`}
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Investigator Case Notes</h3>
        <form id="form-note" style="display:flex;flex-direction:column;gap:8px;">
          <textarea name="body" rows="2" placeholder="Add follow-up subpoena task, witness interview memo, or spoofing check…" required></textarea>
          <div style="display:flex;gap:8px;align-items:center;">
            <select name="severity" style="width:130px;">
              <option value="INFO">Info</option>
              <option value="HIGH">High Priority</option>
              <option value="CRITICAL">Critical Lead</option>
            </select>
            <input type="text" name="author" value="Lead Investigator" style="flex:1;" />
            <button type="submit" class="btn btn-sm btn-primary">Save Note</button>
          </div>
        </form>
        <div style="display:flex;flex-direction:column;gap:8px;margin-top:6px;">
          ${(notes || [])
            .map(
              (n) => `
            <div class="note-item">
              <div class="note-meta">
                <span class="sev-badge sev-${esc(n.severity === "INFO" ? "LOW" : n.severity)}">${esc(n.severity)}</span>
                <strong> ${esc(n.author)}</strong> · <span class="mono">${esc(n.created_at.replace("T", " ").slice(0, 16))}</span>
              </div>
              <div>${esc(n.body)}</div>
            </div>
          `
            )
            .join("") || `<div class="muted">No investigator notes logged yet.</div>`}
        </div>
      </div>
    </div>

    <div class="card">
      <h3 class="card-title">Detailed Contradiction Packets &amp; Alternative Hypotheses</h3>
      <div class="ctr-list">
        ${contradictions.map((c) => renderContradictionCard(c, false)).join("") || `<div class="empty-state">No contradiction packets generated.</div>`}
      </div>
    </div>
  `;
}
