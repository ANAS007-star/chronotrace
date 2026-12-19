// ChronoTrace Custom Interactive Forensic SVG Visualizations
// 100% offline-capable, crisp Retina vector graphics with hover tooltips & click-to-inspect.

import { SOURCE_COLORS, SOURCE_LABELS, esc, formatShortTime, hideTooltip, parseMs, scoreColor, showTooltip } from "./utils.js";

/**
 * 1. Suspect Credibility Semi-Circular Gauge
 */
export function renderCredibilityGauge(score, verdict) {
  const color = scoreColor(score);
  const r = 68;
  const cx = 96;
  const cy = 90;
  const circumference = Math.PI * r;
  const filled = (Math.max(0, Math.min(100, score)) / 100) * circumference;

  return `
    <div class="gauge-wrap">
      <svg viewBox="0 0 192 112" width="192" height="112" aria-label="Alibi Credibility Score ${score}">
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
              fill="none" stroke="rgba(148,163,184,0.16)" stroke-width="14" stroke-linecap="round"/>
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
              fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round"
              stroke-dasharray="${filled} ${circumference}"
              style="filter: drop-shadow(0 0 8px ${color}88); transition: stroke-dasharray 0.6s ease;"/>
        <text x="${cx}" y="${cy - 18}" text-anchor="middle" fill="#f8fafc"
              font-family="ui-monospace, monospace" font-size="34" font-weight="800">${score}</text>
        <text x="${cx}" y="${cy + 2}" text-anchor="middle" fill="#94a3b8"
              font-family="ui-monospace, monospace" font-size="10" letter-spacing="1.4">OUT OF 100</text>
      </svg>
      <div class="verdict-pill ${score >= 72 ? "good" : score >= 40 ? "mid" : ""}">${esc(verdict)}</div>
    </div>
  `;
}

/**
 * 2. Multi-Track Swimming-Lane Forensic Timeline with Curved Contradiction Arcs
 */
export function renderTimelineSVG(analysis, options = {}) {
  const { events, contradictions, metrics } = analysis;
  if (!events.length) return `<div class="empty-state">No events yet. Upload evidence to generate timeline.</div>`;

  const flaggedSet = new Set(metrics.flagged_event_ids || []);
  const activeId = options.activeEventId || null;
  const tracks = ["SMS", "WIFI", "UBER", "PHOTO"];
  const width = 940;
  const padL = 112;
  const padR = 34;
  const padT = 56;
  const laneH = 66;
  const height = padT + tracks.length * laneH + 46;

  const times = events.map((e) => parseMs(e.timestamp));
  const minT = Math.min(...times);
  const maxT = Math.max(...times);
  const spanT = Math.max(maxT - minT, 30 * 60 * 1000);
  const xFor = (ms) => padL + ((ms - minT) / spanT) * (width - padL - padR);
  const yFor = (src) => {
    const idx = Math.max(0, tracks.indexOf(src === "CELL" || src === "BADGE" ? "WIFI" : src));
    return padT + idx * laneH + laneH / 2;
  };

  // Position lookup for curved contradiction arcs
  const pos = {};
  events.forEach((ev) => {
    pos[ev.id] = { x: xFor(parseMs(ev.timestamp)), y: yFor(ev.source_type) };
  });

  // Time grid ticks
  const tickCount = 6;
  let ticksSvg = "";
  for (let i = 0; i <= tickCount; i++) {
    const t = minT + (spanT * i) / tickCount;
    const x = xFor(t);
    ticksSvg += `
      <line x1="${x}" y1="${padT - 10}" x2="${x}" y2="${height - 32}" stroke="rgba(148,163,184,0.1)" stroke-dasharray="3,4"/>
      <text x="${x}" y="${height - 12}" text-anchor="middle" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">${esc(formatShortTime(t))}</text>
    `;
  }

  // Swimlane tracks
  let lanesSvg = "";
  tracks.forEach((src, i) => {
    const y = padT + i * laneH;
    const col = SOURCE_COLORS[src];
    lanesSvg += `
      <rect x="${padL}" y="${y + 4}" width="${width - padL - padR}" height="${laneH - 8}" rx="8"
            fill="rgba(15,23,42,0.52)" stroke="rgba(148,163,184,0.12)"/>
      <circle cx="22" cy="${y + laneH / 2}" r="5" fill="${col}"/>
      <text x="34" y="${y + laneH / 2 + 4}" fill="#cbd5e1" font-size="11.5" font-weight="600">${esc(SOURCE_LABELS[src])}</text>
    `;
  });

  // Contradiction arcs (limit pill badges to top 3 non-overlapping arcs for crisp readability)
  let arcsSvg = "";
  const placedArcLabels = [];
  contradictions.forEach((c, idx) => {
    const a = pos[c.event_a.id];
    const b = pos[c.event_b.id];
    if (!a || !b || c.event_a.id === c.event_b.id) return;
    const midX = (a.x + b.x) / 2;
    const dist = Math.hypot(b.x - a.x, b.y - a.y);
    const curveLift = Math.min(82, Math.max(32, dist * 0.22 + (idx % 3) * 14));
    const ctrlY = Math.max(28, Math.min(a.y, b.y) - curveLift);
    const stroke = c.severity === "CRITICAL" ? "#ef4444" : c.severity === "HIGH" ? "#f97316" : "#f59e0b";
    arcsSvg += `
      <path d="M ${a.x} ${a.y} Q ${midX} ${ctrlY} ${b.x} ${b.y}"
            fill="none" stroke="${stroke}" stroke-width="${idx < 4 ? 2.2 : 1.3}"
            stroke-dasharray="5,4" opacity="${idx < 4 ? 0.88 : 0.36}">
        <animate attributeName="stroke-dashoffset" from="18" to="0" dur="1.4s" repeatCount="indefinite"/>
        <title>${esc(c.headline)}</title>
      </path>
    `;
    const lblX = midX;
    const lblY = (ctrlY + Math.min(a.y, b.y)) / 2 - 14;
    const overlaps = placedArcLabels.some(
      (p) => Math.abs(p.x - lblX) < 92 && Math.abs(p.y - lblY) < 22
    );
    if (c.distance_miles > 0 && idx < 4 && !overlaps && lblY > 34) {
      placedArcLabels.push({ x: lblX, y: lblY });
      arcsSvg += `
        <g transform="translate(${lblX}, ${lblY})">
          <rect x="-44" y="-10" width="88" height="17" rx="8" fill="#1f0a0d" stroke="${stroke}" stroke-width="1"/>
          <text text-anchor="middle" y="2" fill="#fecaca" font-family="ui-monospace, monospace" font-size="8.8" font-weight="700">
            ${c.distance_miles.toFixed(1)} mi · ${Math.round(c.required_speed_mph)} mph
          </text>
        </g>
      `;
    }
  });

  // Event nodes
  let nodesSvg = "";
  events.forEach((ev) => {
    const p = pos[ev.id];
    const col = SOURCE_COLORS[ev.source_type] || "#38bdf8";
    const isFlagged = flaggedSet.has(ev.id);
    const isActive = ev.id === activeId;
    const r = isActive ? 11 : isFlagged ? 8.5 : 6.5;
    nodesSvg += `
      <g class="tl-node" data-event-id="${esc(ev.id)}" style="cursor:pointer;">
        ${isFlagged ? `<circle cx="${p.x}" cy="${p.y}" r="${r + 6}" fill="rgba(239,68,68,0.18)" stroke="#ef4444" stroke-width="1.2" stroke-dasharray="2,2"/>` : ""}
        ${isActive ? `<circle cx="${p.x}" cy="${p.y}" r="${r + 10}" fill="rgba(56,189,248,0.2)" stroke="#38bdf8" stroke-width="2"/>` : ""}
        <circle cx="${p.x}" cy="${p.y}" r="${r}" fill="${col}" stroke="#050912" stroke-width="2"/>
        ${ev.is_alibi_claim ? `<text x="${p.x}" y="${p.y - 13}" text-anchor="middle" fill="#ddd6fe" font-family="ui-monospace, monospace" font-size="8.5" font-weight="700">CLAIM</text>` : ""}
        <text x="${p.x}" y="${p.y + 21}" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="9">${esc(ev.clock_label)}</text>
      </g>
    `;
  });

  return `
    <svg viewBox="0 0 ${width} ${height}" class="interactive-timeline-svg">
      <defs>
        <pattern id="diagHatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="8" stroke="rgba(239,68,68,0.16)" stroke-width="2"/>
        </pattern>
      </defs>
      <text x="${padL}" y="22" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5" letter-spacing="1.2">SYNCHRONIZED MULTI-SOURCE TIMELINE — CLICK ANY NODE TO INSPECT</text>
      ${ticksSvg}
      ${lanesSvg}
      ${arcsSvg}
      ${nodesSvg}
    </svg>
  `;
}

/**
 * 3. Geo-Forensic Spatial Map (Real Lat/Lon Projection, Animated Contradiction Vectors)
 */
export function renderGeoMapSVG(analysis, options = {}) {
  const { case: caze, events, route_segments, metrics } = analysis;
  const geoEvents = events.filter((e) => e.lat !== null && e.lat !== undefined && e.lon !== null && e.lon !== undefined);
  if (!geoEvents.length) return `<div class="empty-state">No geo-tagged artifacts yet.</div>`;

  const flaggedSet = new Set(metrics.flagged_event_ids || []);
  const activeId = options.activeEventId || null;
  const width = 760;
  const height = 430;
  const padL = 62;
  const padR = 82;
  const padT = 58;
  const padB = 58;

  const lats = geoEvents.map((e) => Number(e.lat));
  const lons = geoEvents.map((e) => Number(e.lon));
  if (caze.incident_lat != null) lats.push(Number(caze.incident_lat));
  if (caze.incident_lon != null) lons.push(Number(caze.incident_lon));
  lats.push(Number(caze.home_lat));
  lons.push(Number(caze.home_lon));

  const minLat = Math.min(...lats);
  const maxLat = Math.max(...lats);
  const minLon = Math.min(...lons);
  const maxLon = Math.max(...lons);
  const latSpan = Math.max(maxLat - minLat, 0.025);
  const lonSpan = Math.max(maxLon - minLon, 0.035);

  const proj = (lat, lon) => ({
    x: padL + ((lon - minLon) / lonSpan) * (width - padL - padR),
    y: height - padB - ((lat - minLat) / latSpan) * (height - padT - padB),
  });

  // Coordinate graticule
  let gridSvg = "";
  for (let i = 0; i <= 5; i++) {
    const gx = padL + ((width - padL - padR) * i) / 5;
    const gy = padT + ((height - padT - padB) * i) / 5;
    const lonLbl = (minLon + (lonSpan * i) / 5).toFixed(3);
    const latLbl = (maxLat - (latSpan * i) / 5).toFixed(3);
    gridSvg += `
      <line x1="${gx}" y1="${padT - 16}" x2="${gx}" y2="${height - padB + 16}" stroke="rgba(56,189,248,0.08)"/>
      <line x1="${padL - 12}" y1="${gy}" x2="${width - padR + 12}" y2="${gy}" stroke="rgba(56,189,248,0.08)"/>
      <text x="${gx}" y="${height - 14}" text-anchor="middle" fill="#475569" font-family="ui-monospace, monospace" font-size="9">${lonLbl}°</text>
      <text x="10" y="${gy + 3}" fill="#475569" font-family="ui-monospace, monospace" font-size="9">${latLbl}°</text>
    `;
  }

  // Group events at nearly identical coordinates so labels stay crisp
  const homePt = proj(caze.home_lat, caze.home_lon);
  let zonesSvg = `
    <circle cx="${homePt.x}" cy="${homePt.y}" r="42" fill="rgba(167,139,250,0.06)" stroke="rgba(167,139,250,0.35)" stroke-dasharray="4,4"/>
    <text x="${homePt.x}" y="${homePt.y - 48}" text-anchor="middle" fill="#ddd6fe" font-family="ui-monospace, monospace" font-size="9.5" font-weight="700">BASELINE / CLAIMED ALIBI</text>
  `;
  if (caze.incident_lat != null && caze.incident_lon != null) {
    const incPt = proj(caze.incident_lat, caze.incident_lon);
    zonesSvg += `
      <circle cx="${incPt.x}" cy="${incPt.y}" r="28" fill="rgba(239,68,68,0.12)" stroke="#ef4444" stroke-width="1.5"/>
      <circle cx="${incPt.x}" cy="${incPt.y}" r="46" fill="none" stroke="rgba(239,68,68,0.3)" stroke-dasharray="3,4"/>
      <text x="${incPt.x}" y="${incPt.y + 42}" text-anchor="middle" fill="#fca5a5" font-family="ui-monospace, monospace" font-size="9.5" font-weight="700">INCIDENT SITE</text>
    `;
  }

  // Route segments
  let routesSvg = "";
  (route_segments || []).forEach((seg, idx) => {
    const a = proj(seg.from_lat, seg.from_lon);
    const b = proj(seg.to_lat, seg.to_lon);
    if (Math.hypot(b.x - a.x, b.y - a.y) < 4) return;
    const isImp = seg.status === "IMPOSSIBLE";
    const isSusp = seg.status === "SUSPICIOUS";
    const col = isImp ? "#ef4444" : isSusp ? "#f59e0b" : "#38bdf8";
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2;
    const offset = (idx % 2 === 0 ? -1 : 1) * 28;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const len = Math.max(1, Math.hypot(dx, dy));
    const cx = mx - (dy / len) * offset;
    const cy = my + (dx / len) * offset;
    routesSvg += `
      <path d="M ${a.x} ${a.y} Q ${cx} ${cy} ${b.x} ${b.y}"
            fill="none" stroke="${col}" stroke-width="${isImp ? 2.6 : 1.7}"
            stroke-dasharray="${isImp ? "6,4" : "none"}" opacity="0.86">
        ${isImp ? `<animate attributeName="stroke-dashoffset" from="20" to="0" dur="1.1s" repeatCount="indefinite"/>` : ""}
      </path>
    `;
    if (seg.distance_miles >= 1.2) {
      const lx = (mx + cx) / 2;
      const ly = (my + cy) / 2;
      routesSvg += `
        <g transform="translate(${lx}, ${ly})">
          <rect x="-38" y="-9" width="76" height="16" rx="7" fill="${isImp ? "#2a080c" : "#0b1526"}" stroke="${col}" stroke-width="1"/>
          <text text-anchor="middle" y="2.5" fill="${isImp ? "#fecaca" : "#bae6fd"}" font-family="ui-monospace, monospace" font-size="8.5" font-weight="700">
            ${seg.distance_miles.toFixed(1)}m · ${Math.round(seg.required_speed_mph)}mph
          </text>
        </g>
      `;
    }
  });

  // Deduplicated pin clusters with smart edge-aware & collision-free label placement
  const locCounts = {};
  const drawnLabels = [];
  let pinsSvg = "";
  geoEvents.forEach((ev) => {
    const key = `${Number(ev.lat).toFixed(3)},${Number(ev.lon).toFixed(3)}`;
    const slot = locCounts[key] || 0;
    locCounts[key] = slot + 1;
    const base = proj(ev.lat, ev.lon);
    const angle = slot * 1.15;
    const spread = slot === 0 ? 0 : 14;
    const x = base.x + Math.cos(angle) * spread;
    const y = base.y + Math.sin(angle) * spread;
    const col = SOURCE_COLORS[ev.source_type] || "#38bdf8";
    const isFlagged = flaggedSet.has(ev.id);
    const isActive = ev.id === activeId;
    const labelNear = drawnLabels.some((p) => Math.hypot(p.x - x, p.y - y) < 38);
    const onRightHalf = x > width * 0.62;
    const showLabel = slot === 0 && !labelNear;
    if (showLabel) drawnLabels.push({ x, y });
    pinsSvg += `
      <g class="map-node" data-event-id="${esc(ev.id)}" style="cursor:pointer;">
        ${isActive ? `<circle cx="${x}" cy="${y}" r="18" fill="rgba(56,189,248,0.22)" stroke="#38bdf8" stroke-width="2"/>` : ""}
        ${isFlagged && !isActive ? `<circle cx="${x}" cy="${y}" r="13" fill="rgba(239,68,68,0.18)" stroke="#ef4444" stroke-width="1.2"/>` : ""}
        <circle cx="${x}" cy="${y}" r="7.5" fill="${col}" stroke="#050912" stroke-width="2"/>
        ${
          showLabel
            ? `<text x="${onRightHalf ? x - 13 : x + 13}" y="${y + 4}" text-anchor="${onRightHalf ? "end" : "start"}" fill="#e2e8f0" font-size="10.5" font-weight="600" style="text-shadow:0 1px 6px #000">${esc((ev.location_name || ev.title).slice(0, 24))}</text>`
            : ""
        }
      </g>
    `;
  });

  return `
    <svg viewBox="0 0 ${width} ${height}" class="interactive-map-svg">
      <rect width="${width}" height="${height}" fill="#050a14"/>
      ${gridSvg}
      ${zonesSvg}
      ${routesSvg}
      ${pinsSvg}
      <text x="${width - 14}" y="22" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="9.5">WGS-84 PROJECTION · HAVERSINE KINEMATICS</text>
    </svg>
  `;
}

/**
 * 4. Spacetime Minkowski Feasibility Cone (Distance from Home vs. Time)
 * Proves mathematically what is physically reachable vs impossible!
 */
export function renderSpacetimeConeSVG(analysis) {
  const { events, parameters, metrics } = analysis;
  const geo = events.filter((e) => e.distance_from_home_miles !== null && e.distance_from_home_miles !== undefined);
  if (geo.length < 2) return `<div class="empty-state">Need at least 2 geo-located events to render the Spacetime Cone.</div>`;

  const flaggedSet = new Set(metrics.flagged_event_ids || []);
  const width = 880;
  const height = 390;
  const padL = 62;
  const padR = 30;
  const padT = 36;
  const padB = 46;

  const times = geo.map((e) => parseMs(e.timestamp));
  const minT = Math.min(...times);
  const maxT = Math.max(...times);
  const spanT = Math.max(maxT - minT, 30 * 60 * 1000);
  const maxDist = Math.max(10, ...geo.map((e) => Number(e.distance_from_home_miles))) * 1.18;

  const xFor = (ms) => padL + ((ms - minT) / spanT) * (width - padL - padR);
  const yFor = (dist) => height - padB - (dist / maxDist) * (height - padT - padB);

  // Anchor the reachable speed cone at the earliest alibi claim (or first event)
  const anchor = geo.find((e) => e.is_alibi_claim) || geo[0];
  const anchorMs = parseMs(anchor.timestamp);
  const anchorD = Number(anchor.distance_from_home_miles);
  const ax = xFor(anchorMs);
  const ay = yFor(anchorD);

  const buildConePath = (mph) => {
    const dtHoursRight = (maxT - anchorMs) / 3600000;
    const dMaxRight = anchorD + mph * dtHoursRight;
    const yEndTop = Math.max(padT, yFor(dMaxRight));
    const yEndBot = Math.min(height - padB, yFor(Math.max(0, anchorD - mph * dtHoursRight)));
    return `M ${ax} ${ay} L ${width - padR} ${yEndTop} L ${width - padR} ${yEndBot} Z`;
  };

  // Axis grid
  let grid = "";
  for (let i = 0; i <= 5; i++) {
    const d = (maxDist * i) / 5;
    const y = yFor(d);
    grid += `
      <line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="rgba(148,163,184,0.1)"/>
      <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">${d.toFixed(1)} mi</text>
    `;
  }
  for (let i = 0; i <= 5; i++) {
    const t = minT + (spanT * i) / 5;
    const x = xFor(t);
    grid += `
      <line x1="${x}" y1="${padT}" x2="${x}" y2="${height - padB}" stroke="rgba(148,163,184,0.08)"/>
      <text x="${x}" y="${height - 18}" text-anchor="middle" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">${esc(formatShortTime(t))}</text>
    `;
  }

  // Trajectory polyline
  const polyPoints = geo.map((e) => `${xFor(parseMs(e.timestamp))},${yFor(Number(e.distance_from_home_miles))}`).join(" ");

  let pointsSvg = "";
  const placedConeLabels = [];
  geo.forEach((ev) => {
    const x = xFor(parseMs(ev.timestamp));
    const y = yFor(Number(ev.distance_from_home_miles));
    const col = SOURCE_COLORS[ev.source_type] || "#38bdf8";
    const isFlag = flaggedSet.has(ev.id);
    const collide = placedConeLabels.some((p) => Math.abs(p.x - x) < 58 && Math.abs(p.y - y) < 20);
    const ly = collide ? y + 18 : y - 11;
    placedConeLabels.push({ x, y: ly });
    pointsSvg += `
      <g class="cone-node" data-event-id="${esc(ev.id)}" style="cursor:pointer;">
        ${isFlag ? `<circle cx="${x}" cy="${y}" r="12" fill="rgba(239,68,68,0.22)" stroke="#ef4444" stroke-width="1.3"/>` : ""}
        <circle cx="${x}" cy="${y}" r="6.5" fill="${col}" stroke="#050912" stroke-width="2"/>
        <text x="${x}" y="${ly}" text-anchor="middle" fill="${isFlag ? "#fecaca" : "#cbd5e1"}" font-family="ui-monospace, monospace" font-size="9">${esc(ev.source_type)} ${ev.distance_from_home_miles.toFixed(1)}m</text>
      </g>
    `;
  });

  return `
    <svg viewBox="0 0 ${width} ${height}" class="interactive-cone-svg">
      <rect width="${width}" height="${height}" fill="#050a14"/>
      ${grid}
      <!-- Physically reachable speed cones from ${esc(anchor.clock_label)} -->
      <path d="${buildConePath(parameters.max_plausible_mph)}" fill="rgba(16,185,129,0.09)" stroke="rgba(16,185,129,0.45)" stroke-dasharray="4,3"/>
      <path d="${buildConePath(30)}" fill="rgba(56,189,248,0.1)" stroke="rgba(56,189,248,0.4)"/>
      <polyline points="${polyPoints}" fill="none" stroke="rgba(239,68,68,0.65)" stroke-width="2"/>
      ${pointsSvg}
      <text x="${padL}" y="20" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10">
        LIGHT CONE ORIGIN: ${esc(anchor.clock_label)} (${esc(anchor.source_type)}) · THRESHOLD ${parameters.max_plausible_mph} MPH
      </text>
      <text x="${width / 2}" y="${height - 4}" text-anchor="middle" fill="#64748b" font-size="10.5">Elapsed Forensic Time</text>
      <text x="16" y="${height / 2}" transform="rotate(-90 16 ${height / 2})" text-anchor="middle" fill="#64748b" font-size="10.5">Distance from Baseline (mi)</text>
    </svg>
  `;
}

/**
 * 5. NetworkX Contradiction Knowledge Graph (Radial Forensic Layout)
 */
export function renderKnowledgeGraphSVG(analysis) {
  const { graph } = analysis;
  if (!graph || !graph.nodes.length) return `<div class="empty-state">No graph nodes available.</div>`;

  const width = 880;
  const height = 470;
  const cx = width / 2;
  const cy = height / 2;

  const suspect = graph.nodes.find((n) => n.kind === "SUSPECT");
  const evidenceNodes = graph.nodes.filter((n) => n.kind === "CLAIM" || n.kind === "EVIDENCE");
  const locNodes = graph.nodes.filter((n) => n.kind === "LOCATION");

  const pos = {};
  if (suspect) pos[suspect.id] = { x: cx, y: cy };

  evidenceNodes.forEach((n, i) => {
    const angle = (i / Math.max(1, evidenceNodes.length)) * Math.PI * 2 - Math.PI / 2;
    pos[n.id] = { x: cx + Math.cos(angle) * 145, y: cy + Math.sin(angle) * 135 };
  });

  locNodes.forEach((n, i) => {
    const angle = (i / Math.max(1, locNodes.length)) * Math.PI * 2 - Math.PI / 4;
    pos[n.id] = { x: cx + Math.cos(angle) * 290, y: cy + Math.sin(angle) * 188 };
  });

  let edgesSvg = "";
  graph.edges.forEach((e) => {
    const a = pos[e.source];
    const b = pos[e.target];
    if (!a || !b) return;
    if (e.kind === "CONTRADICTS") {
      edgesSvg += `
        <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"
              stroke="#ef4444" stroke-width="2.5" stroke-dasharray="6,4" opacity="0.92">
          <animate attributeName="stroke-dashoffset" from="20" to="0" dur="1.2s" repeatCount="indefinite"/>
        </line>
      `;
    } else if (e.kind === "LOCATED_AT") {
      edgesSvg += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="rgba(148,163,184,0.18)" stroke-width="1"/>`;
    } else {
      edgesSvg += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="rgba(56,189,248,0.16)" stroke-width="1"/>`;
    }
  });

  let nodesSvg = "";
  graph.nodes.forEach((n) => {
    const p = pos[n.id];
    if (!p) return;
    const isSuspect = n.kind === "SUSPECT";
    const isLoc = n.kind === "LOCATION";
    const col = SOURCE_COLORS[n.source_type] || "#64748b";
    const r = isSuspect ? 26 : isLoc ? 12 : n.flagged ? 15 : 11;
    const clickAttr = !isSuspect && !isLoc ? `class="graph-node" data-event-id="${esc(n.id)}" style="cursor:pointer;"` : "";
    nodesSvg += `
      <g ${clickAttr}>
        ${n.flagged && !isSuspect ? `<circle cx="${p.x}" cy="${p.y}" r="${r + 5}" fill="rgba(239,68,68,0.2)" stroke="#ef4444" stroke-width="1.2"/>` : ""}
        <circle cx="${p.x}" cy="${p.y}" r="${r}" fill="${isSuspect ? "#1e1b4b" : col}" stroke="${n.flagged ? "#ef4444" : "#0b1220"}" stroke-width="2.2"/>
        <text x="${p.x}" y="${p.y + r + 14}" text-anchor="middle" fill="${isSuspect ? "#fff" : "#cbd5e1"}" font-size="${isSuspect ? 12 : 9.5}" font-weight="${isSuspect ? 700 : 500}">
          ${esc(n.label.slice(0, 24))}
        </text>
        ${isSuspect ? `<text x="${p.x}" y="${p.y + 4}" text-anchor="middle" fill="#fca5a5" font-family="ui-monospace, monospace" font-size="9" font-weight="700">SUBJECT</text>` : ""}
      </g>
    `;
  });

  return `
    <svg viewBox="0 0 ${width} ${height}" class="interactive-graph-svg">
      <rect width="${width}" height="${height}" fill="#050a14"/>
      <text x="18" y="22" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10">
        NETWORKX CONTRADICTION GRAPH · ${graph.stats.node_count} NODES · ${graph.stats.edge_count} EDGES · ${graph.stats.conflict_edges} CONFLICT LINKS
      </text>
      ${edgesSvg}
      ${nodesSvg}
    </svg>
  `;
}

/**
 * Bind interactive hover tooltips & click-to-inspect handlers for all SVG viz nodes.
 */
export function bindVizInteractions(container, analysis, onSelectEvent) {
  const byId = Object.fromEntries(analysis.events.map((e) => [e.id, e]));
  container.querySelectorAll("[data-event-id]").forEach((el) => {
    const id = el.getAttribute("data-event-id");
    const ev = byId[id];
    if (!ev) return;

    el.addEventListener("mouseenter", (evt) => {
      showTooltip(
        evt,
        `
          <div style="display:flex;gap:6px;align-items:center;margin-bottom:4px;">
            <span class="src-badge src-${esc(ev.source_type)}">${esc(ev.source_type)}</span>
            <strong class="mono">${esc(ev.clock_label)}</strong>
          </div>
          <div style="font-weight:700;margin-bottom:2px;">${esc(ev.title)}</div>
          <div style="color:#94a3b8;font-size:11.5px;margin-bottom:4px;">${esc(ev.content.slice(0, 120))}</div>
          <div class="mono" style="font-size:10.5px;color:#38bdf8;">
            ${esc(ev.location_name || "No location")}${ev.distance_from_home_miles != null ? ` · ${ev.distance_from_home_miles.toFixed(1)} mi from home` : ""}
          </div>
        `
      );
    });
    el.addEventListener("mousemove", (evt) => {
      if (document.querySelector(".viz-tooltip")?.style.display === "block") {
        showTooltip(evt, document.querySelector(".viz-tooltip").innerHTML);
      }
    });
    el.addEventListener("mouseleave", hideTooltip);
    el.addEventListener("click", () => {
      hideTooltip();
      onSelectEvent(id);
    });
  });
}
