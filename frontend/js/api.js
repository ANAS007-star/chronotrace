// ChronoTrace REST API Client

async function request(url, options = {}) {
  const resp = await fetch(url, options);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

export const api = {
  health: () => request("/api/health"),
  listCases: () => request("/api/cases"),
  createCase: (payload) =>
    request("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  analyzeCase: (caseId, params = {}) =>
    request(`/api/cases/${encodeURIComponent(caseId)}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params),
    }),
  addEvent: (caseId, payload) =>
    request(`/api/cases/${encodeURIComponent(caseId)}/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  deleteEvent: (caseId, eventId) =>
    request(`/api/cases/${encodeURIComponent(caseId)}/events/${encodeURIComponent(eventId)}`, {
      method: "DELETE",
    }),
  uploadEvidence: (caseId, formData) =>
    request(`/api/cases/${encodeURIComponent(caseId)}/upload`, {
      method: "POST",
      body: formData,
    }),
  addNote: (caseId, payload) =>
    request(`/api/cases/${encodeURIComponent(caseId)}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  sampleEvidence: () => request("/api/sample-evidence"),
};
