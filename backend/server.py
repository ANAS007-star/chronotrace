"""ChronoTrace REST API & Static Web Server (Werkzeug WSGI)."""

from __future__ import annotations

import csv
import html
import io
import json
import mimetypes
import os
import uuid
from typing import Any

from werkzeug.exceptions import HTTPException, NotFound
from werkzeug.routing import Map, Rule
from werkzeug.serving import run_simple
from werkzeug.wrappers import Request, Response

from .db import Database
from .forensics import analyze_case
from .parsers import detect_alibi_claim, infer_location, parse_evidence_upload, parse_timestamp
from .seed_cases import SEED_CASES

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")


def ensure_seeded(db: Database) -> None:
    if db.has_cases():
        return
    for bundle in SEED_CASES:
        created = db.create_case(bundle["case"])
        db.add_events(
            created["id"],
            bundle["events"],
            artifact_name="seed_evidence_bundle",
            action="CASE_SEEDED",
        )


def _json_response(payload: Any, status: int = 200) -> Response:
    body = json.dumps(payload, indent=2, default=str)
    return Response(
        body,
        status=status,
        mimetype="application/json",
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
            "Cache-Control": "no-store",
        },
    )


def _build_printable_report(analysis: dict[str, Any]) -> str:
    case = analysis["case"]
    m = analysis["metrics"]
    brief = analysis["interrogation_brief"]
    contradictions = analysis["contradictions"]
    events = analysis["events"]

    ctr_rows = "".join(
        f"""
        <div class="ctr-card sev-{html.escape(c['severity'].lower())}">
          <div class="ctr-head">
            <span class="badge">{html.escape(c['severity'])}</span>
            <strong>{html.escape(c['title'])}</strong>
            <span class="meta">Conf: {int(c['confidence']*100)}%</span>
          </div>
          <p>{html.escape(c['explanation'])}</p>
          <div class="metrics">
            <span>Distance: <b>{c['distance_miles']:.2f} mi</b> ({c['distance_km']:.2f} km)</span>
            <span>Time Gap: <b>{c['time_delta_minutes']:.1f} min</b></span>
            <span>Req. Speed: <b>{c['required_speed_mph']:.1f} mph</b></span>
          </div>
          <p class="question"><b>Suggested Cross-Exam:</b> {html.escape(c['cross_exam_question'])}</p>
          <p class="alt"><b>Benign Alternatives to Rule Out:</b> {html.escape('; '.join(c['benign_alternatives']))}</p>
        </div>
        """
        for c in contradictions
    ) or "<p>No contradictions detected under current forensic thresholds.</p>"

    ev_rows = "".join(
        f"""
        <tr>
          <td>{html.escape(e['clock_label'])}</td>
          <td><b>{html.escape(e['source_type'])}</b></td>
          <td>{html.escape(e['title'])}</td>
          <td>{html.escape(e.get('location_name') or '—')}</td>
          <td class="mono">{html.escape(e['sha256_hash'][:12])}…</td>
        </tr>
        """
        for e in events
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>ChronoTrace Forensic Brief — {html.escape(case['code'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #0f172a; max-width: 900px; margin: 32px auto; padding: 0 24px; line-height: 1.5; }}
  header {{ border-bottom: 3px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; display:flex; justify-content:space-between; align-items:flex-end; }}
  h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.02em; }}
  .sub {{ color: #475569; font-size: 13px; }}
  .scorebox {{ text-align:right; }}
  .score {{ font-size: 32px; font-weight: 800; color: {'#dc2626' if m['credibility_score'] < 45 else '#d97706' if m['credibility_score'] < 75 else '#059669'}; }}
  .kpis {{ display:grid; grid-template-columns: repeat(4, 1fr); gap:12px; margin-bottom: 24px; }}
  .kpi {{ border:1px solid #cbd5e1; border-radius:8px; padding:12px; background:#f8fafc; }}
  .kpi span {{ display:block; font-size:11px; text-transform:uppercase; color:#64748b; }}
  .kpi strong {{ font-size:20px; }}
  .ctr-card {{ border:1px solid #cbd5e1; border-left:5px solid #dc2626; border-radius:8px; padding:14px 16px; margin-bottom:14px; background:#fff; break-inside: avoid; }}
  .ctr-card.sev-high {{ border-left-color: #ea580c; }}
  .ctr-card.sev-medium {{ border-left-color: #ca8a04; }}
  .ctr-head {{ display:flex; align-items:center; gap:10px; margin-bottom:6px; }}
  .badge {{ font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px; background:#0f172a; color:#fff; }}
  .meta {{ margin-left:auto; font-size:12px; color:#64748b; }}
  .metrics {{ display:flex; gap:18px; font-size:12px; background:#f1f5f9; padding:8px 10px; border-radius:6px; margin:8px 0; }}
  .question {{ font-size:13px; margin:8px 0 4px; }}
  .alt {{ font-size:12px; color:#475569; margin:0; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; margin-top:10px; }}
  th, td {{ border-bottom:1px solid #e2e8f0; text-align:left; padding:8px; }}
  th {{ background:#f1f5f9; font-size:11px; text-transform:uppercase; color:#475569; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size:11px; }}
  .notice {{ margin-top:24px; padding:12px; background:#fef3c7; border:1px solid #fcd34d; border-radius:6px; font-size:12px; }}
  @media print {{ .no-print {{ display:none; }} }}
</style>
</head>
<body>
  <button class="no-print" onclick="window.print()" style="margin-bottom:16px;padding:8px 16px;background:#0f172a;color:#fff;border:none;border-radius:6px;cursor:pointer;">Print / Save as PDF</button>
  <header>
    <div>
      <div class="sub">CHRONOTRACE FORENSIC BRIEF · {html.escape(case['code'])}</div>
      <h1>{html.escape(case['title'])}</h1>
      <div class="sub">Suspect: <b>{html.escape(case['suspect_name'])}</b> · Baseline: {html.escape(case['home_location'])}</div>
    </div>
    <div class="scorebox">
      <div class="score">{m['credibility_score']}/100</div>
      <div class="sub"><b>{html.escape(m['verdict'])}</b></div>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi"><span>Total Artifacts</span><strong>{m['total_events']}</strong></div>
    <div class="kpi"><span>Contradictions</span><strong>{m['total_contradictions']}</strong></div>
    <div class="kpi"><span>Peak Req. Speed</span><strong>{m['peak_required_speed_mph']:.0f} mph</strong></div>
    <div class="kpi"><span>Max Distance Gap</span><strong>{m['max_distance_anomaly_miles']:.1f} mi</strong></div>
  </div>

  <h2>Executive Summary</h2>
  <p>{html.escape(brief['executive_summary'])}</p>

  <h2>Identified Contradictions &amp; Physical Impossibilities</h2>
  {ctr_rows}

  <h2>Chain-of-Custody Evidence Ledger</h2>
  <table>
    <thead><tr><th>Time</th><th>Source</th><th>Artifact</th><th>Location</th><th>SHA-256</th></tr></thead>
    <tbody>{ev_rows}</tbody>
  </table>

  <div class="notice">
    <b>Responsible-AI &amp; Evidentiary Notice:</b> {html.escape(brief['responsible_ai_notice'])}
  </div>
</body>
</html>"""


class ChronoTraceApp:
    def __init__(self, db_path: str | None = None, seed: bool = True) -> None:
        self.db = Database(db_path)
        if seed:
            ensure_seeded(self.db)
        self.url_map = Map(
            [
                Rule("/api/health", endpoint="health", methods=["GET"]),
                Rule("/api/cases", endpoint="list_cases", methods=["GET"]),
                Rule("/api/cases", endpoint="create_case", methods=["POST"]),
                Rule("/api/cases/<case_id>", endpoint="delete_case", methods=["DELETE"]),
                Rule("/api/cases/<case_id>/analyze", endpoint="analyze", methods=["GET", "POST"]),
                Rule("/api/cases/<case_id>/events", endpoint="add_event", methods=["POST"]),
                Rule("/api/cases/<case_id>/events/<event_id>", endpoint="delete_event", methods=["DELETE"]),
                Rule("/api/cases/<case_id>/upload", endpoint="upload_evidence", methods=["POST"]),
                Rule("/api/cases/<case_id>/notes", endpoint="list_notes", methods=["GET"]),
                Rule("/api/cases/<case_id>/notes", endpoint="add_note", methods=["POST"]),
                Rule("/api/cases/<case_id>/custody", endpoint="list_custody", methods=["GET"]),
                Rule("/api/cases/<case_id>/export/<fmt>", endpoint="export_report", methods=["GET"]),
                Rule("/api/sample-evidence", endpoint="sample_evidence", methods=["GET"]),
                Rule("/", endpoint="static_index", methods=["GET"]),
                Rule("/<path:filename>", endpoint="static_file", methods=["GET"]),
            ]
        )

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        request = Request(environ)
        if request.method == "OPTIONS":
            return _json_response({"ok": True})(environ, start_response)
        adapter = self.url_map.bind_to_environ(environ)
        try:
            endpoint, values = adapter.match()
            handler = getattr(self, f"handle_{endpoint}")
            response = handler(request, **values)
        except NotFound:
            if request.path.startswith("/api/"):
                response = _json_response({"error": "Endpoint not found"}, 404)
            else:
                response = self._serve_file("index.html")
        except HTTPException as exc:
            response = _json_response({"error": exc.description}, exc.code or 400)
        except ValueError as exc:
            response = _json_response({"error": str(exc)}, 400)
        except Exception as exc:
            response = _json_response({"error": f"Server error: {exc}"}, 500)
        return response(environ, start_response)

    def _serve_file(self, rel_path: str) -> Response:
        safe_path = os.path.normpath(os.path.join(FRONTEND_DIR, rel_path))
        if not safe_path.startswith(os.path.abspath(FRONTEND_DIR)) or not os.path.isfile(safe_path):
            return Response("Not found", status=404)
        mime, _ = mimetypes.guess_type(safe_path)
        if safe_path.endswith(".js"):
            mime = "application/javascript"
        elif safe_path.endswith(".css"):
            mime = "text/css"
        with open(safe_path, "rb") as f:
            data = f.read()
        return Response(data, mimetype=mime or "application/octet-stream", headers={"Cache-Control": "no-store"})

    def handle_static_index(self, request: Request) -> Response:
        return self._serve_file("index.html")

    def handle_static_file(self, request: Request, filename: str) -> Response:
        return self._serve_file(filename)

    def handle_health(self, request: Request) -> Response:
        return _json_response(
            {
                "status": "ok",
                "service": "ChronoTrace Forensic Engine",
                "version": "1.0.0",
                "gemini_enabled": bool(os.getenv("GEMINI_API_KEY")),
            }
        )

    def handle_list_cases(self, request: Request) -> Response:
        cases = self.db.list_cases()
        enriched = []
        for c in cases:
            events = self.db.list_events(c["id"])
            res = analyze_case(c, events)
            enriched.append(
                {
                    **c,
                    "credibility_score": res["metrics"]["credibility_score"],
                    "verdict": res["metrics"]["verdict"],
                    "contradiction_count": res["metrics"]["total_contradictions"],
                }
            )
        return _json_response({"cases": enriched})

    def handle_create_case(self, request: Request) -> Response:
        body = request.get_json(force=True, silent=True) or {}
        if not body.get("title") or not body.get("suspect_name"):
            return _json_response({"error": "title and suspect_name are required"}, 400)
        created = self.db.create_case(body)
        return _json_response({"case": created}, 201)

    def handle_delete_case(self, request: Request, case_id: str) -> Response:
        ok = self.db.delete_case(case_id)
        if not ok:
            return _json_response({"error": "Case not found"}, 404)
        return _json_response({"deleted": case_id})

    def handle_analyze(self, request: Request, case_id: str) -> Response:
        case = self.db.get_case(case_id)
        if not case:
            return _json_response({"error": "Case not found"}, 404)
        params: dict[str, Any] = dict(request.args)
        if request.method == "POST":
            params.update(request.get_json(force=True, silent=True) or {})
        max_mph = float(params.get("max_plausible_mph", 65.0))
        tol_min = float(params.get("clock_tolerance_min", 2.0))
        window_min = float(params.get("alibi_window_min", 120.0))

        events = self.db.list_events(case_id)
        result = analyze_case(
            case,
            events,
            max_plausible_mph=max(10.0, min(200.0, max_mph)),
            clock_tolerance_min=max(0.0, min(30.0, tol_min)),
            alibi_window_min=max(15.0, min(720.0, window_min)),
        )
        result["notes"] = self.db.list_notes(case_id)
        result["custody"] = self.db.list_custody(case_id)
        return _json_response(result)

    def handle_add_event(self, request: Request, case_id: str) -> Response:
        case = self.db.get_case(case_id)
        if not case:
            return _json_response({"error": "Case not found"}, 404)
        body = request.get_json(force=True, silent=True) or {}
        if not body.get("content") and not body.get("title"):
            return _json_response({"error": "title or content is required"}, 400)

        source_type = str(body.get("source_type", "SMS")).upper()
        content = str(body.get("content") or body.get("title"))
        title = str(body.get("title") or f"{source_type} Event")
        default_date = (case.get("incident_time") or "2026-11-14T00:00:00").split("T")[0]
        ts = parse_timestamp(body.get("timestamp"), default_date=default_date)

        loc_name = body.get("location_name")
        lat = body.get("lat")
        lon = body.get("lon")
        if (lat is None or lon is None) and body.get("auto_locate", True):
            inf_loc, inf_lat, inf_lon = infer_location(
                f"{loc_name or ''} {title} {content}",
                case["home_location"],
                case["home_lat"],
                case["home_lon"],
            )
            if not loc_name and inf_loc:
                loc_name = inf_loc
            if lat is None and inf_lat is not None:
                lat, lon = inf_lat, inf_lon

        is_claim, claim_cat = detect_alibi_claim(content, source_type)
        if body.get("is_alibi_claim") is not None:
            is_claim = bool(body["is_alibi_claim"])
        if body.get("claim_category"):
            claim_cat = body["claim_category"]

        ev = {
            "id": f"ev-{uuid.uuid4().hex[:8]}",
            "source_type": source_type,
            "timestamp": ts,
            "title": title,
            "content": content,
            "location_name": loc_name,
            "lat": float(lat) if lat not in (None, "") else None,
            "lon": float(lon) if lon not in (None, "") else None,
            "confidence": float(body.get("confidence", 0.95 if source_type != "SMS" else 0.62)),
            "reliability_tier": "SELF_REPORTED" if source_type == "SMS" else "VERY_HIGH",
            "is_alibi_claim": is_claim,
            "claim_category": claim_cat,
            "metadata": body.get("metadata") or {},
        }
        inserted = self.db.add_events(case_id, [ev], artifact_name="live-manual-inject", action="EVENT_INJECTED")
        analysis = analyze_case(case, self.db.list_events(case_id))
        return _json_response({"event": inserted[0], "analysis": analysis}, 201)

    def handle_delete_event(self, request: Request, case_id: str, event_id: str) -> Response:
        ok = self.db.delete_event(case_id, event_id)
        if not ok:
            return _json_response({"error": "Event not found"}, 404)
        case = self.db.get_case(case_id)
        analysis = analyze_case(case, self.db.list_events(case_id)) if case else None
        return _json_response({"deleted": event_id, "analysis": analysis})

    def handle_upload_evidence(self, request: Request, case_id: str) -> Response:
        case = self.db.get_case(case_id)
        if not case:
            return _json_response({"error": "Case not found"}, 404)
        default_date = (case.get("incident_time") or "2026-11-14T00:00:00").split("T")[0]
        source_hint = request.form.get("source_type") or None
        parsed_all: list[dict[str, Any]] = []
        artifact_names: list[str] = []

        if request.content_type and "multipart/form-data" in request.content_type:
            for file_obj in request.files.getlist("files"):
                if not file_obj.filename:
                    continue
                raw = file_obj.read()
                parsed = parse_evidence_upload(
                    raw,
                    file_obj.filename,
                    source_hint=source_hint,
                    home_location=case["home_location"],
                    home_lat=case["home_lat"],
                    home_lon=case["home_lon"],
                    default_date=default_date,
                )
                parsed_all.extend(parsed)
                artifact_names.append(file_obj.filename)
            raw_text = (request.form.get("raw_text") or "").strip()
            if raw_text:
                fname = request.form.get("filename") or "pasted_evidence.txt"
                parsed_all.extend(
                    parse_evidence_upload(
                        raw_text.encode("utf-8"),
                        fname,
                        source_hint=source_hint,
                        home_location=case["home_location"],
                        home_lat=case["home_lat"],
                        home_lon=case["home_lon"],
                        default_date=default_date,
                    )
                )
                artifact_names.append(fname)
        else:
            body = request.get_json(force=True, silent=True) or {}
            raw_text = str(body.get("raw_text") or "").strip()
            fname = str(body.get("filename") or "pasted_evidence.txt")
            source_hint = body.get("source_type") or None
            if raw_text:
                parsed_all = parse_evidence_upload(
                    raw_text.encode("utf-8"),
                    fname,
                    source_hint=source_hint,
                    home_location=case["home_location"],
                    home_lat=case["home_lat"],
                    home_lon=case["home_lon"],
                    default_date=default_date,
                )
                artifact_names.append(fname)

        if not parsed_all:
            return _json_response({"error": "No valid evidence records could be parsed from the upload."}, 400)

        inserted = self.db.add_events(
            case_id,
            parsed_all,
            artifact_name=", ".join(artifact_names) or "upload",
            action="FILE_UPLOAD_INGESTED",
        )
        analysis = analyze_case(case, self.db.list_events(case_id))
        return _json_response(
            {
                "ingested_count": len(inserted),
                "events": inserted,
                "artifacts": artifact_names,
                "analysis": analysis,
            },
            201,
        )

    def handle_list_notes(self, request: Request, case_id: str) -> Response:
        return _json_response({"notes": self.db.list_notes(case_id)})

    def handle_add_note(self, request: Request, case_id: str) -> Response:
        body = request.get_json(force=True, silent=True) or {}
        if not (body.get("body") or "").strip():
            return _json_response({"error": "Note body is required"}, 400)
        note = self.db.add_note(
            case_id,
            body=body["body"].strip(),
            author=body.get("author") or "Lead Investigator",
            event_id=body.get("event_id"),
            severity=body.get("severity") or "INFO",
        )
        return _json_response({"note": note}, 201)

    def handle_list_custody(self, request: Request, case_id: str) -> Response:
        return _json_response({"custody": self.db.list_custody(case_id)})

    def handle_export_report(self, request: Request, case_id: str, fmt: str) -> Response:
        case = self.db.get_case(case_id)
        if not case:
            return _json_response({"error": "Case not found"}, 404)
        analysis = analyze_case(case, self.db.list_events(case_id))
        fmt = fmt.lower()
        if fmt == "json":
            return Response(
                json.dumps(analysis, indent=2, default=str),
                mimetype="application/json",
                headers={"Content-Disposition": f'attachment; filename="{case["code"]}-forensic-report.json"'},
            )
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Timestamp", "Source", "Title", "Location", "Lat", "Lon", "DistanceFromHomeMi", "SHA256", "Content"])
            for ev in analysis["events"]:
                w.writerow([
                    ev["timestamp"], ev["source_type"], ev["title"], ev.get("location_name") or "",
                    ev.get("lat") or "", ev.get("lon") or "", ev.get("distance_from_home_miles") or "",
                    ev["sha256_hash"], ev["content"],
                ])
            return Response(
                buf.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": f'attachment; filename="{case["code"]}-timeline.csv"'},
            )
        if fmt == "html":
            return Response(_build_printable_report(analysis), mimetype="text/html")
        return _json_response({"error": f"Unsupported export format: {fmt}"}, 400)

    def handle_sample_evidence(self, request: Request) -> Response:
        return _json_response(
            {
                "sms_example": (
                    "2026-11-14 01:50:00 | SMS | I was asleep at home all night, never left bed.\n"
                    "2026-11-14 02:18:00 | WIFI | Connected to SSID='NightOwl_Guest' at 40.6602, -73.9690 (NightOwl Coffee Roasters)\n"
                    "2026-11-14 02:23:00 | UBER | Pickup at Meridian Vault & Storage 40.6501, -73.9496 fare $29.40"
                ),
                "json_example": json.dumps(
                    [
                        {
                            "source_type": "WIFI",
                            "timestamp": "2026-11-14T02:16:00",
                            "title": "Airport Lounge AP Ping",
                            "content": "Device MAC A4:C3:F0:88:12:E9 authenticated at JFK Terminal 4 Wi-Fi",
                            "location_name": "JFK Terminal 4",
                            "lat": 40.6413,
                            "lon": -73.7781,
                        }
                    ],
                    indent=2,
                ),
            }
        )


def create_app(db_path: str | None = None, seed: bool = True) -> ChronoTraceApp:
    return ChronoTraceApp(db_path=db_path, seed=seed)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5055"))
    app = create_app()
    print(f"ChronoTrace Forensic Engine running at http://127.0.0.1:{port}")
    run_simple("127.0.0.1", port, app, use_debugger=False, use_reloader=False, threaded=True)
