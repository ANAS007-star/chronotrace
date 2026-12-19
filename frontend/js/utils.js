// ChronoTrace UI utilities & visual constants

export const SOURCE_COLORS = {
  SMS: "#a78bfa",
  WIFI: "#38bdf8",
  UBER: "#10b981",
  PHOTO: "#f59e0b",
  CELL: "#f472b6",
  BADGE: "#f472b6",
  SUSPECT: "#ef4444",
  LOCATION: "#64748b",
};

export const SOURCE_LABELS = {
  SMS: "SMS / Claims",
  WIFI: "Wi-Fi Logs",
  UBER: "Uber / Rides",
  PHOTO: "Photo EXIF",
  CELL: "Cell Tower",
  BADGE: "Keycard",
};

export function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function parseMs(iso) {
  if (!iso) return 0;
  return new Date(String(iso).replace(" ", "T")).getTime() || 0;
}

export function formatShortTime(ms) {
  const d = new Date(ms);
  let h = d.getHours();
  const m = String(d.getMinutes()).padStart(2, "0");
  const ampm = h >= 12 ? "PM" : "AM";
  h = h % 12 || 12;
  return `${h}:${m} ${ampm}`;
}

export function scoreTier(score) {
  if (score < 40) return "low";
  if (score < 72) return "mid";
  return "high";
}

export function scoreColor(score) {
  if (score < 40) return "#ef4444";
  if (score < 72) return "#f59e0b";
  return "#10b981";
}

export function toast(message, kind = "info") {
  const stack = document.getElementById("toast-stack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, 3400);
}

let tooltipEl = null;

export function showTooltip(evt, htmlContent) {
  if (!tooltipEl) {
    tooltipEl = document.createElement("div");
    tooltipEl.className = "viz-tooltip";
    document.body.appendChild(tooltipEl);
  }
  tooltipEl.innerHTML = htmlContent;
  tooltipEl.style.display = "block";
  const pad = 14;
  const left = Math.min(window.innerWidth - 300, evt.clientX + pad);
  const top = Math.min(window.innerHeight - 160, evt.clientY + pad);
  tooltipEl.style.left = `${Math.max(10, left)}px`;
  tooltipEl.style.top = `${Math.max(10, top)}px`;
}

export function hideTooltip() {
  if (tooltipEl) tooltipEl.style.display = "none";
}
