"""Automated test suite for ChronoTrace backend, physics engine, parsers, and API."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile

import pytest
from PIL import Image
from werkzeug.test import Client
from werkzeug.wrappers import Response

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend.forensics import analyze_case, haversine_miles
from backend.parsers import detect_alibi_claim, parse_evidence_upload, parse_image_exif
from backend.server import create_app


def test_haversine_distance_midtown_to_brooklyn():
    # Midtown Manhattan to NightOwl Coffee Roasters (Prospect Heights, Brooklyn)
    d = haversine_miles(40.7580, -73.9855, 40.6602, -73.9690)
    assert 6.5 < d < 7.2


def test_nlp_alibi_claim_detection():
    is_claim, cat = detect_alibi_claim("I was asleep at home all night!", "SMS")
    assert is_claim is True
    assert cat == "SLEEPING_AT_HOME"

    is_claim_2, cat_2 = detect_alibi_claim("My phone died around 2 AM", "SMS")
    assert is_claim_2 is True
    assert cat_2 == "DEVICE_OFFLINE_CLAIM"

    is_claim_wifi, _ = detect_alibi_claim("I was asleep at home", "WIFI")
    assert is_claim_wifi is False


def test_parse_mixed_unstructured_logs():
    raw = (
        "2026-11-14 01:45:00 | SMS | I was asleep at home all night\n"
        "2026-11-14 02:14:00 | WIFI | Connected to NightOwl Coffee Shop Wi-Fi at 40.6602, -73.9690\n"
        "2026-11-14 02:22:00 | UBER | Pickup at Meridian Vault 40.6501, -73.9496 fare $32.00\n"
    ).encode("utf-8")
    parsed = parse_evidence_upload(raw, "mixed.log")
    assert len(parsed) == 3
    assert parsed[0]["source_type"] == "SMS"
    assert parsed[0]["is_alibi_claim"] is True
    assert parsed[1]["source_type"] == "WIFI"
    assert abs(parsed[1]["lat"] - 40.6602) < 0.001
    assert parsed[2]["source_type"] == "UBER"
    assert len(parsed[0]["sha256_hash"]) == 64


def test_parse_real_exif_image_with_tamper_flag():
    img = Image.new("RGB", (64, 64), color=(15, 25, 45))
    exif = img.getexif()
    exif[271] = "Apple"
    exif[272] = "iPhone 15 Pro"
    exif[305] = "Adobe Photoshop 25.0"
    exif[306] = "2026:11:14 02:14:00"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())

    parsed = parse_image_exif(buf.getvalue(), "dock_photo.jpg")
    assert len(parsed) == 1
    assert parsed[0]["source_type"] == "PHOTO"
    assert parsed[0]["timestamp"] == "2026-11-14T02:14:00"
    assert any("PHOTOSHOP" in f for f in parsed[0]["metadata"]["tamper_flags"])


def test_impossible_travel_detection_and_slider_sensitivity():
    case = {
        "id": "test-case",
        "code": "CT-TEST-01",
        "title": "Test",
        "suspect_name": "Alex Doe",
        "home_location": "Midtown",
        "home_lat": 40.7580,
        "home_lon": -73.9855,
    }
    events = [
        {
            "id": "e1",
            "source_type": "SMS",
            "timestamp": "2026-11-14T02:00:00",
            "title": "Alibi text",
            "content": "I was asleep at home",
            "location_name": "Midtown",
            "lat": 40.7580,
            "lon": -73.9855,
            "confidence": 0.6,
            "is_alibi_claim": True,
            "claim_category": "SLEEPING_AT_HOME",
        },
        {
            "id": "e2",
            "source_type": "WIFI",
            "timestamp": "2026-11-14T02:10:00",
            "title": "Airport Wi-Fi",
            "content": "Connected at JFK",
            "location_name": "JFK Terminal 4",
            "lat": 40.6413,
            "lon": -73.7781,
            "confidence": 0.96,
            "is_alibi_claim": False,
        },
    ]
    res = analyze_case(case, events, max_plausible_mph=65.0, clock_tolerance_min=0.0)
    assert res["metrics"]["total_contradictions"] >= 1
    assert res["contradictions"][0]["severity"] == "CRITICAL"
    assert res["contradictions"][0]["required_speed_mph"] > 70.0
    assert res["metrics"]["credibility_score"] < 80
    assert res["graph"]["stats"]["conflict_edges"] >= 1


@pytest.fixture
def client():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test.db")
        app = create_app(db_path=db_path, seed=True)
        yield Client(app, Response)


def test_api_end_to_end(client: Client):
    # Health
    r = client.get("/api/health")
    assert r.status_code == 200
    assert json.loads(r.data)["status"] == "ok"

    # Seeded cases exist
    r = client.get("/api/cases")
    assert r.status_code == 200
    cases = json.loads(r.data)["cases"]
    assert len(cases) == 3

    case_id = cases[0]["id"]

    # Analyze flagship case
    r = client.post(
        f"/api/cases/{case_id}/analyze",
        data=json.dumps({"max_plausible_mph": 65, "clock_tolerance_min": 2}),
        content_type="application/json",
    )
    assert r.status_code == 200
    analysis = json.loads(r.data)
    assert analysis["metrics"]["total_contradictions"] >= 3
    assert analysis["metrics"]["credibility_score"] < 50

    # Inject live event
    r = client.post(
        f"/api/cases/{case_id}/events",
        data=json.dumps(
            {
                "source_type": "WIFI",
                "timestamp": "2026-11-14T02:16:00",
                "title": "JFK Lounge Wi-Fi",
                "content": "Connected to JFK Terminal 4 Wi-Fi",
                "location_name": "JFK Terminal 4",
                "lat": 40.6413,
                "lon": -73.7781,
            }
        ),
        content_type="application/json",
    )
    assert r.status_code == 201
    ev_id = json.loads(r.data)["event"]["id"]

    # Upload pasted evidence
    r = client.post(
        f"/api/cases/{case_id}/upload",
        data=json.dumps(
            {
                "filename": "test_upload.log",
                "raw_text": "2026-11-14 02:20:00 | UBER | Ride from Pier 44 Harbor Warehouse 40.6782, -74.0124",
            }
        ),
        content_type="application/json",
    )
    assert r.status_code == 201
    assert json.loads(r.data)["ingested_count"] == 1

    # Add note
    r = client.post(
        f"/api/cases/{case_id}/notes",
        data=json.dumps({"body": "Subpoena AP router NTP logs.", "severity": "HIGH"}),
        content_type="application/json",
    )
    assert r.status_code == 201

    # Exports
    assert client.get(f"/api/cases/{case_id}/export/json").status_code == 200
    assert client.get(f"/api/cases/{case_id}/export/csv").status_code == 200
    html_resp = client.get(f"/api/cases/{case_id}/export/html")
    assert html_resp.status_code == 200
    assert b"ChronoTrace Forensic Brief" in html_resp.data

    # Delete injected event
    assert client.delete(f"/api/cases/{case_id}/events/{ev_id}").status_code == 200
