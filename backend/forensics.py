"""ChronoTrace Core Forensic AI Engine.

Performs:
1. Haversine geodesic distance & kinematic speed / feasibility calculations.
2. Direct Alibi vs. Observed Digital Evidence contradiction detection.
3. Sequential Teleportation / Impossible Travel detection across consecutive events.
4. Temporal Silence / Device-Offline Claim contradictions.
5. Photo EXIF Tampering & Metadata integrity analysis.
6. NetworkX Contradiction Knowledge Graph construction & centrality scoring.
7. Suspect Credibility Index (0-100), Interrogation Cross-Examination Questions,
   and Responsible-AI Alternative Benign Hypotheses (bias/spoofing mitigation).
8. Optional live Gemini REST enrichment when GEMINI_API_KEY is configured.
"""

from __future__ import annotations

import json
import math
import os
import urllib.request
from collections import Counter
from datetime import datetime
from typing import Any

import networkx as nx

EARTH_RADIUS_MILES = 3958.7613
EARTH_RADIUS_KM = 6371.0088

HIGH_RELIABILITY_SOURCES = {"WIFI", "UBER", "CELL", "BADGE", "PHOTO"}


def parse_iso(ts: str) -> datetime:
    clean = str(ts).strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(clean, fmt)
        except ValueError:
            pass
    return datetime.fromisoformat(clean)


def haversine_miles(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    )
    return 2.0 * EARTH_RADIUS_MILES * math.asin(min(1.0, math.sqrt(a)))


def miles_to_km(miles: float) -> float:
    return miles * 1.609344


def format_clock(ts: str) -> str:
    dt = parse_iso(ts)
    hour = dt.hour % 12 or 12
    ampm = "AM" if dt.hour < 12 else "PM"
    return f"{hour}:{dt.minute:02d} {ampm}"


def _severity_from_speed(speed_mph: float, max_plausible_mph: float) -> tuple[str, int]:
    if speed_mph >= max_plausible_mph * 2.5 or speed_mph >= 150:
        return ("CRITICAL", 98)
    if speed_mph >= max_plausible_mph * 1.4:
        return ("HIGH", 85)
    return ("MEDIUM", 68)


def _smart_truncate(text: str, limit: int = 52) -> str:
    clean = " ".join(str(text).split())
    if len(clean) <= limit:
        return clean
    cut = clean[:limit].rsplit(" ", 1)[0]
    return f"{cut}…"


def _source_label(source_type: str) -> str:
    return {
        "SMS": "Text Message",
        "UBER": "Uber Receipt",
        "WIFI": "Wi-Fi Connection Log",
        "PHOTO": "Photo EXIF",
        "CELL": "Cell Tower Ping",
        "BADGE": "Keycard / Badge Log",
    }.get(source_type, source_type)


def _generate_benign_alternatives(contradiction_type: str, ev_b: dict[str, Any]) -> list[str]:
    """Responsible-AI check: surface plausible non-guilty explanations to prevent tunnel vision."""
    src = ev_b.get("source_type")
    if contradiction_type == "ALIBI_LOCATION_MISMATCH":
        if src == "WIFI":
            return [
                "Device left with another individual or friend at the venue",
                "Delayed DHCP lease logging or NTP router clock skew",
                "MAC/BSSID spoofing or stale cached network probe",
            ]
        if src == "UBER":
            return [
                "Account used to book a ride for a third party (guest trip)",
                "Shared ride-hailing account across household members",
                "Receipt timestamp reflects fare settlement rather than pickup",
            ]
        return [
            "Device physically separated from suspect during window",
            "Automatic cloud backup / timestamp timezone offset",
        ]
    if contradiction_type == "IMPOSSIBLE_TRAVEL":
        return [
            "GPS multipath error or cell-tower handoff jump in dense urban canyon",
            "Unsynchronized device clock or VPN exit-node geolocation skew",
            "Concurrent login on secondary device linked to same account",
        ]
    if contradiction_type == "OFFLINE_ACTIVITY_CONFLICT":
        return [
            "Scheduled message or automated background sync while locked",
            "Brief temporary reconnect after battery charge",
        ]
    if contradiction_type == "EXIF_TAMPER_ANOMALY":
        return [
            "Image re-saved via messaging app (WhatsApp/iMessage routinely strips EXIF)",
            "Photo edited solely for brightness/cropping before sharing",
        ]
    return ["Independent human verification recommended before prosecutorial reliance"]


def _generate_cross_exam_question(c: dict[str, Any], suspect_name: str) -> str:
    ev_a = c["event_a"]
    ev_b = c["event_b"]
    t_a = format_clock(ev_a["timestamp"])
    t_b = format_clock(ev_b["timestamp"])
    dist = c.get("distance_miles", 0)
    speed = c.get("required_speed_mph", 0)
    loc_b = ev_b.get("location_name") or "an unverified remote site"

    if c["type"] == "ALIBI_LOCATION_MISMATCH":
        return (
            f"{suspect_name}, at {t_a} your message stated \"{ev_a['content']}\". "
            f"Can you explain how your registered device generated a {_source_label(ev_b['source_type']).lower()} "
            f"at {loc_b} — {dist:.1f} miles away — at {t_b}?"
        )
    if c["type"] == "IMPOSSIBLE_TRAVEL":
        return (
            f"Your records place you at {ev_a.get('location_name') or 'Location A'} at {t_a} and "
            f"{loc_b} at {t_b} ({dist:.1f} miles apart). Traveling that distance in "
            f"{c['time_delta_minutes']:.0f} minutes requires {speed:.0f} mph — who else had access to your phone or account?"
        )
    if c["type"] == "OFFLINE_ACTIVITY_CONFLICT":
        return (
            f"You claimed your phone was offline at {t_a}, yet your device actively authenticated at "
            f"{loc_b} at {t_b}. How do you account for that live network session?"
        )
    return (
        f"Metadata forensics flagged {ev_b.get('title', 'an image artifact')} for potential alteration "
        f"({', '.join(ev_b.get('metadata', {}).get('tamper_flags', [])) or 'timestamp drift'}). "
        f"Do you have the original unedited camera file?"
    )


def analyze_case(
    case: dict[str, Any],
    events: list[dict[str, Any]],
    max_plausible_mph: float = 65.0,
    clock_tolerance_min: float = 2.0,
    alibi_window_min: float = 120.0,
) -> dict[str, Any]:
    """Run full forensic timeline, kinematic, NLP, and graph analysis."""
    sorted_events = sorted(events, key=lambda e: parse_iso(e["timestamp"]))
    home_lat = float(case["home_lat"])
    home_lon = float(case["home_lon"])

    # Enrich every event with distance from home & parsed timestamp
    enriched_events: list[dict[str, Any]] = []
    for ev in sorted_events:
        ev_copy = dict(ev)
        ev_copy["clock_label"] = format_clock(ev["timestamp"])
        if ev.get("lat") is not None and ev.get("lon") is not None:
            d_home = haversine_miles(home_lat, home_lon, float(ev["lat"]), float(ev["lon"]))
            ev_copy["distance_from_home_miles"] = round(d_home, 2)
            ev_copy["distance_from_home_km"] = round(miles_to_km(d_home), 2)
        else:
            ev_copy["distance_from_home_miles"] = None
            ev_copy["distance_from_home_km"] = None
        enriched_events.append(ev_copy)

    contradictions: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    cid_counter = 1

    def add_contradiction(payload: dict[str, Any]) -> None:
        nonlocal cid_counter
        key = (payload["type"], payload["event_a"]["id"], payload["event_b"]["id"])
        rev_key = (payload["type"], payload["event_b"]["id"], payload["event_a"]["id"])
        if key in seen_pairs or rev_key in seen_pairs:
            return
        seen_pairs.add(key)
        payload["id"] = f"ctr-{cid_counter:03d}"
        cid_counter += 1
        payload["benign_alternatives"] = _generate_benign_alternatives(
            payload["type"], payload["event_b"]
        )
        payload["cross_exam_question"] = _generate_cross_exam_question(
            payload, case["suspect_name"]
        )
        contradictions.append(payload)

    # 1. DIRECT ALIBI CLAIM vs. REMOTE PHYSICAL/DIGITAL EVIDENCE
    alibi_claims = [e for e in enriched_events if e.get("is_alibi_claim")]
    observed_geo = [
        e for e in enriched_events
        if e.get("source_type") in HIGH_RELIABILITY_SOURCES
        and e.get("lat") is not None and e.get("lon") is not None
    ]

    for claim in alibi_claims:
        t_claim = parse_iso(claim["timestamp"])
        c_lat = float(claim["lat"]) if claim.get("lat") is not None else home_lat
        c_lon = float(claim["lon"]) if claim.get("lon") is not None else home_lon
        is_offline_claim = claim.get("claim_category") == "DEVICE_OFFLINE_CLAIM"

        for obs in observed_geo:
            if obs["id"] == claim["id"]:
                continue
            t_obs = parse_iso(obs["timestamp"])
            delta_min = abs((t_obs - t_claim).total_seconds()) / 60.0
            if delta_min > alibi_window_min:
                continue

            effective_min = max(delta_min - clock_tolerance_min, 0.5)
            dist_miles = haversine_miles(c_lat, c_lon, float(obs["lat"]), float(obs["lon"]))
            req_speed = dist_miles / (effective_min / 60.0) if effective_min > 0 else 9999.0

            if is_offline_claim and delta_min <= 90:
                add_contradiction(
                    {
                        "type": "OFFLINE_ACTIVITY_CONFLICT",
                        "severity": "HIGH",
                        "confidence": 0.91,
                        "score": 88,
                        "title": f"Device Offline Claim vs. Live {_source_label(obs['source_type'])}",
                        "headline": (
                            f"Suspect claimed offline at {claim['clock_label']}, yet "
                            f"{_source_label(obs['source_type'])} logged activity at {obs['clock_label']}"
                        ),
                        "explanation": (
                            f"Text message \"{claim['content']}\" ({claim['clock_label']}) asserts the device was dead/offline, "
                            f"but an authenticated {obs['source_type']} event occurred {delta_min:.0f} min later at "
                            f"{obs.get('location_name') or 'unknown coordinates'}."
                        ),
                        "distance_miles": round(dist_miles, 2),
                        "distance_km": round(miles_to_km(dist_miles), 2),
                        "time_delta_minutes": round(delta_min, 1),
                        "required_speed_mph": round(min(req_speed, 999.0), 1),
                        "event_a": _slim_event(claim),
                        "event_b": _slim_event(obs),
                        "physics_impossible": req_speed > max_plausible_mph,
                    }
                )
                continue

            # If suspect claims SLEEPING/AT_HOME and observed event is > 1.5 miles away within window
            is_home_claim = claim.get("claim_category") in ("SLEEPING_AT_HOME", "AT_HOME", "AT_WORK", "SOCIAL_DINNER")
            if is_home_claim and dist_miles >= 1.5 and (req_speed > max_plausible_mph * 0.45 or claim.get("claim_category") == "SLEEPING_AT_HOME"):
                impossible = req_speed > max_plausible_mph or claim.get("claim_category") == "SLEEPING_AT_HOME"
                if dist_miles >= 5.0 and delta_min <= 45:
                    sev, score = "CRITICAL", 97
                elif req_speed > max_plausible_mph:
                    sev, score = _severity_from_speed(req_speed, max_plausible_mph)
                elif dist_miles >= 4.0:
                    sev, score = "HIGH", 86
                else:
                    sev, score = "MEDIUM", 70

                add_contradiction(
                    {
                        "type": "ALIBI_LOCATION_MISMATCH",
                        "severity": sev,
                        "confidence": round(min(0.99, obs.get("confidence", 0.9) * 0.98), 2),
                        "score": score,
                        "title": f"Alibi Claim Broken by {_source_label(obs['source_type'])}",
                        "headline": (
                            f"Text says \"{_smart_truncate(claim['content'], 50)}\" — but {_source_label(obs['source_type'])} "
                            f"pings {dist_miles:.1f} mi away at {obs['clock_label']}"
                        ),
                        "explanation": (
                            f"At {claim['clock_label']}, suspect sent: \"{claim['content']}\" "
                            f"(claimed: {claim.get('location_name') or 'Home'}). Only {delta_min:.0f} minutes "
                            f"{'later' if t_obs >= t_claim else 'earlier'} ({obs['clock_label']}), "
                            f"a {obs['source_type']} record ({obs['title']}) placed the device at "
                            f"{obs.get('location_name') or 'a remote coordinate'} — {dist_miles:.2f} miles "
                            f"({miles_to_km(dist_miles):.2f} km) away. Required transit speed: "
                            f"{min(req_speed, 999.0):.1f} mph (threshold: {max_plausible_mph:.0f} mph)."
                        ),
                        "distance_miles": round(dist_miles, 2),
                        "distance_km": round(miles_to_km(dist_miles), 2),
                        "time_delta_minutes": round(delta_min, 1),
                        "required_speed_mph": round(min(req_speed, 999.0), 1),
                        "event_a": _slim_event(claim),
                        "event_b": _slim_event(obs),
                        "physics_impossible": impossible,
                    }
                )

    # 2. SEQUENTIAL TELEPORTATION / IMPOSSIBLE TRAVEL between any two geo-tagged events
    geo_events = [
        e for e in enriched_events
        if e.get("lat") is not None and e.get("lon") is not None
    ]
    for i in range(len(geo_events) - 1):
        ev_a = geo_events[i]
        ev_b = geo_events[i + 1]
        t_a = parse_iso(ev_a["timestamp"])
        t_b = parse_iso(ev_b["timestamp"])
        delta_min = abs((t_b - t_a).total_seconds()) / 60.0
        dist_miles = haversine_miles(
            float(ev_a["lat"]), float(ev_a["lon"]),
            float(ev_b["lat"]), float(ev_b["lon"]),
        )
        if dist_miles < 1.2:
            continue

        # Allow clock drift tolerance
        effective_min = max(delta_min - clock_tolerance_min, 0.25)
        req_speed = dist_miles / (effective_min / 60.0)
        if req_speed > max_plausible_mph and delta_min <= 180:
            # Skip duplicate exact-same-pair already caught as ALIBI_LOCATION_MISMATCH
            if any(
                {c["event_a"]["id"], c["event_b"]["id"]} == {ev_a["id"], ev_b["id"]}
                for c in contradictions
            ):
                continue
            sev, score = _severity_from_speed(req_speed, max_plausible_mph)
            add_contradiction(
                {
                    "type": "IMPOSSIBLE_TRAVEL",
                    "severity": sev,
                    "confidence": round(min(ev_a.get("confidence", 0.85), ev_b.get("confidence", 0.9)), 2),
                    "score": score,
                    "title": f"Physical Impossibility · {req_speed:.0f} mph Jump",
                    "headline": (
                        f"{dist_miles:.1f} mi in {delta_min:.0f} min between {ev_a['source_type']} "
                        f"and {ev_b['source_type']} ({req_speed:.0f} mph required)"
                    ),
                    "explanation": (
                        f"At {ev_a['clock_label']}, {ev_a['title']} is recorded at {ev_a.get('location_name') or 'Origin'}. "
                        f"Just {delta_min:.1f} minutes later at {ev_b['clock_label']}, {ev_b['title']} is recorded at "
                        f"{ev_b.get('location_name') or 'Destination'} ({dist_miles:.2f} mi / {miles_to_km(dist_miles):.2f} km away). "
                        f"Sustained speed required: {req_speed:.1f} mph — exceeding the {max_plausible_mph:.0f} mph urban/highway ceiling "
                        f"by {(req_speed - max_plausible_mph):.1f} mph."
                    ),
                    "distance_miles": round(dist_miles, 2),
                    "distance_km": round(miles_to_km(dist_miles), 2),
                    "time_delta_minutes": round(delta_min, 1),
                    "required_speed_mph": round(min(req_speed, 999.0), 1),
                    "event_a": _slim_event(ev_a),
                    "event_b": _slim_event(ev_b),
                    "physics_impossible": True,
                }
            )

    # 3. PHOTO EXIF TAMPERING / METADATA ANOMALIES
    for ev in enriched_events:
        meta = ev.get("metadata") or {}
        flags = meta.get("tamper_flags") or []
        if ev["source_type"] == "PHOTO" and flags:
            add_contradiction(
                {
                    "type": "EXIF_TAMPER_ANOMALY",
                    "severity": "MEDIUM",
                    "confidence": 0.78,
                    "score": 66,
                    "title": f"Photo Metadata Tamper Alert · {', '.join(flags)}",
                    "headline": f"{ev['title']} exhibits forensic metadata flags: {', '.join(flags)}",
                    "explanation": (
                        f"EXIF inspection on {ev.get('source_file') or ev['title']} detected "
                        f"{', '.join(flags)}. Modified or stripped camera headers weaken the reliability "
                        f"of the claimed capture time ({ev['clock_label']}) and require original device extraction."
                    ),
                    "distance_miles": float(ev.get("distance_from_home_miles") or 0.0),
                    "distance_km": float(ev.get("distance_from_home_km") or 0.0),
                    "time_delta_minutes": 0.0,
                    "required_speed_mph": 0.0,
                    "event_a": _slim_event(ev),
                    "event_b": _slim_event(ev),
                    "physics_impossible": False,
                }
            )

    # Sort contradictions by severity then score
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    contradictions.sort(key=lambda c: (sev_rank.get(c["severity"], 9), -c["score"]))

    # 4. ROUTE SEGMENTS for Geo-Forensic Spatial Map & Spacetime Cone
    route_segments: list[dict[str, Any]] = []
    for i in range(len(geo_events) - 1):
        a = geo_events[i]
        b = geo_events[i + 1]
        dt_min = abs((parse_iso(b["timestamp"]) - parse_iso(a["timestamp"])).total_seconds()) / 60.0
        dist = haversine_miles(float(a["lat"]), float(a["lon"]), float(b["lat"]), float(b["lon"]))
        eff_min = max(dt_min - clock_tolerance_min, 0.25)
        speed = dist / (eff_min / 60.0) if dist >= 0.05 else 0.0
        is_imp = dist >= 1.2 and speed > max_plausible_mph
        route_segments.append(
            {
                "from_id": a["id"],
                "to_id": b["id"],
                "from_label": a.get("location_name") or a["title"],
                "to_label": b.get("location_name") or b["title"],
                "from_lat": a["lat"],
                "from_lon": a["lon"],
                "to_lat": b["lat"],
                "to_lon": b["lon"],
                "from_time": a["clock_label"],
                "to_time": b["clock_label"],
                "distance_miles": round(dist, 2),
                "time_delta_minutes": round(dt_min, 1),
                "required_speed_mph": round(min(speed, 999.0), 1),
                "status": "IMPOSSIBLE" if is_imp else ("SUSPICIOUS" if speed > max_plausible_mph * 0.72 else "PLAUSIBLE"),
            }
        )

    # 5. NETWORKX CONTRADICTION KNOWLEDGE GRAPH
    graph_data = _build_knowledge_graph(case, enriched_events, contradictions)

    # 6. CREDIBILITY SCORE (0–100, higher = more trustworthy alibi)
    penalty = 0.0
    for c in contradictions:
        if c["severity"] == "CRITICAL":
            penalty += 28.0
        elif c["severity"] == "HIGH":
            penalty += 18.0
        else:
            penalty += 9.0
    credibility_score = max(4, min(100, round(100.0 - penalty)))

    if credibility_score < 30:
        verdict = "ALIBI COLLAPSED"
        verdict_detail = (
            "Multiple mathematically impossible spatiotemporal conflicts directly refute the suspect's stated alibi."
        )
    elif credibility_score < 55:
        verdict = "HIGHLY COMPROMISED"
        verdict_detail = (
            "Significant contradictions exist between self-reported messages and high-reliability digital logs."
        )
    elif credibility_score < 80:
        verdict = "DISCREPANCIES DETECTED"
        verdict_detail = (
            "Timeline contains notable anomalies warranting secondary device verification and witness corroboration."
        )
    else:
        verdict = "LARGELY CONSISTENT"
        verdict_detail = (
            "Observed digital artifacts align with the suspect's stated movements within physical tolerances."
        )

    # 7. SUMMARY METRICS & BREAKDOWN
    source_counts = dict(Counter(e["source_type"] for e in enriched_events))
    sev_counts = {
        "CRITICAL": sum(1 for c in contradictions if c["severity"] == "CRITICAL"),
        "HIGH": sum(1 for c in contradictions if c["severity"] == "HIGH"),
        "MEDIUM": sum(1 for c in contradictions if c["severity"] == "MEDIUM"),
    }
    max_speed = max((c["required_speed_mph"] for c in contradictions), default=0.0)
    max_dist = max((c["distance_miles"] for c in contradictions), default=0.0)
    flagged_event_ids = sorted(
        {c["event_a"]["id"] for c in contradictions} | {c["event_b"]["id"] for c in contradictions}
    )

    # Attach incident proximity if case defines incident coords
    incident_proximity = []
    if case.get("incident_lat") is not None and case.get("incident_lon") is not None:
        inc_lat = float(case["incident_lat"])
        inc_lon = float(case["incident_lon"])
        for ev in geo_events:
            d_inc = haversine_miles(inc_lat, inc_lon, float(ev["lat"]), float(ev["lon"]))
            if d_inc <= 3.0:
                incident_proximity.append(
                    {
                        "event_id": ev["id"],
                        "title": ev["title"],
                        "source_type": ev["source_type"],
                        "clock_label": ev["clock_label"],
                        "distance_miles": round(d_inc, 2),
                    }
                )
        incident_proximity.sort(key=lambda x: x["distance_miles"])

    # Optional Gemini LLM narrative synthesis (never breaks offline!)
    ai_narrative = _maybe_gemini_narrative(case, contradictions, verdict) or _build_deterministic_narrative(
        case, enriched_events, contradictions, credibility_score, verdict
    )

    return {
        "case": case,
        "parameters": {
            "max_plausible_mph": max_plausible_mph,
            "clock_tolerance_min": clock_tolerance_min,
            "alibi_window_min": alibi_window_min,
        },
        "metrics": {
            "credibility_score": credibility_score,
            "verdict": verdict,
            "verdict_detail": verdict_detail,
            "total_events": len(enriched_events),
            "alibi_claims_count": len(alibi_claims),
            "total_contradictions": len(contradictions),
            "severity_counts": sev_counts,
            "peak_required_speed_mph": round(max_speed, 1),
            "max_distance_anomaly_miles": round(max_dist, 2),
            "source_counts": source_counts,
            "flagged_event_ids": flagged_event_ids,
        },
        "events": enriched_events,
        "contradictions": contradictions,
        "route_segments": route_segments,
        "graph": graph_data,
        "incident_proximity": incident_proximity,
        "interrogation_brief": {
            "executive_summary": ai_narrative,
            "ai_engine": "Gemini + ChronoTrace Physics/Graph" if os.getenv("GEMINI_API_KEY") else "ChronoTrace Deterministic NLP + Physics + NetworkX",
            "questions": [
                {
                    "id": c["id"],
                    "severity": c["severity"],
                    "topic": c["title"],
                    "question": c["cross_exam_question"],
                }
                for c in contradictions[:6]
            ],
            "responsible_ai_notice": (
                "Probabilistic forensic aid only — never sole proof of guilt. "
                "Verify device possession, carrier NTP sync, MAC randomization, and guest ride-share usage."
            ),
        },
    }


def _slim_event(ev: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": ev["id"],
        "source_type": ev["source_type"],
        "timestamp": ev["timestamp"],
        "clock_label": ev.get("clock_label") or format_clock(ev["timestamp"]),
        "title": ev["title"],
        "content": ev["content"],
        "location_name": ev.get("location_name"),
        "lat": ev.get("lat"),
        "lon": ev.get("lon"),
        "reliability_tier": ev.get("reliability_tier"),
        "metadata": ev.get("metadata") or {},
        "source_file": ev.get("source_file"),
        "sha256_hash": ev.get("sha256_hash"),
    }


def _build_knowledge_graph(
    case: dict[str, Any],
    events: list[dict[str, Any]],
    contradictions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build NetworkX contradiction & entity graph with centrality scores."""
    g = nx.Graph()
    nodes_meta: dict[str, dict[str, Any]] = {}

    suspect_node = f"suspect:{case['id']}"
    g.add_node(suspect_node)
    nodes_meta[suspect_node] = {
        "id": suspect_node,
        "label": case["suspect_name"],
        "kind": "SUSPECT",
        "source_type": "SUSPECT",
        "flagged": len(contradictions) > 0,
    }

    loc_nodes: dict[str, str] = {}
    for ev in events:
        nid = ev["id"]
        g.add_node(nid)
        nodes_meta[nid] = {
            "id": nid,
            "label": f"{ev['clock_label']} · {ev['title'][:24]}",
            "full_title": ev["title"],
            "kind": "CLAIM" if ev.get("is_alibi_claim") else "EVIDENCE",
            "source_type": ev["source_type"],
            "clock_label": ev["clock_label"],
            "flagged": False,
        }
        g.add_edge(suspect_node, nid, kind="ATTRIBUTED_TO", weight=1.0)

        loc = ev.get("location_name")
        if loc:
            if loc not in loc_nodes:
                lid = f"loc:{len(loc_nodes)}"
                loc_nodes[loc] = lid
                g.add_node(lid)
                nodes_meta[lid] = {
                    "id": lid,
                    "label": loc[:26],
                    "full_title": loc,
                    "kind": "LOCATION",
                    "source_type": "LOCATION",
                    "flagged": False,
                }
            g.add_edge(nid, loc_nodes[loc], kind="LOCATED_AT", weight=1.0)

    edges: list[dict[str, Any]] = []
    for u, v, data in g.edges(data=True):
        edges.append({"source": u, "target": v, "kind": data["kind"], "severity": "NORMAL", "label": ""})

    for c in contradictions:
        a_id = c["event_a"]["id"]
        b_id = c["event_b"]["id"]
        if a_id == b_id:
            nodes_meta[a_id]["flagged"] = True
            continue
        nodes_meta[a_id]["flagged"] = True
        nodes_meta[b_id]["flagged"] = True
        g.add_edge(a_id, b_id, kind="CONTRADICTS", weight=3.0)
        lbl = (
            f"{c['distance_miles']:.1f} mi · {c['required_speed_mph']:.0f} mph"
            if c.get("distance_miles", 0) > 0
            else c["type"]
        )
        edges.append(
            {
                "source": a_id,
                "target": b_id,
                "kind": "CONTRADICTS",
                "severity": c["severity"],
                "label": lbl,
                "contradiction_id": c["id"],
            }
        )

    centrality = nx.degree_centrality(g) if g.number_of_nodes() > 0 else {}
    nodes = []
    for nid, meta in nodes_meta.items():
        meta["centrality"] = round(float(centrality.get(nid, 0.0)), 3)
        nodes.append(meta)

    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "node_count": g.number_of_nodes(),
            "edge_count": len(edges),
            "conflict_edges": sum(1 for e in edges if e["kind"] == "CONTRADICTS"),
        },
    }


def _build_deterministic_narrative(
    case: dict[str, Any],
    events: list[dict[str, Any]],
    contradictions: list[dict[str, Any]],
    score: int,
    verdict: str,
) -> str:
    if not contradictions:
        return (
            f"Across {len(events)} cross-referenced artifacts for {case['suspect_name']}, "
            f"ChronoTrace identified no physically impossible spatiotemporal conflicts under current "
            f"thresholds (Alibi Credibility: {score}/100 — {verdict})."
        )
    top = contradictions[0]
    return (
        f"Forensic reconstruction for {case['suspect_name']} ({case['code']}) ingested {len(events)} "
        f"multi-source records and isolated {len(contradictions)} timeline contradiction(s), yielding an "
        f"Alibi Credibility Index of {score}/100 ({verdict}). The highest-severity conflict ({top['severity']}) "
        f"links {top['event_a']['source_type']} at {top['event_a']['clock_label']} with "
        f"{top['event_b']['source_type']} at {top['event_b']['clock_label']}: {top['headline']}."
    )


def _maybe_gemini_narrative(
    case: dict[str, Any],
    contradictions: list[dict[str, Any]],
    verdict: str,
) -> str | None:
    """Optional Gemini API enhancement if GEMINI_API_KEY env var is set."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or not contradictions:
        return None
    try:
        bullet_list = "\n".join(f"- [{c['severity']}] {c['headline']}" for c in contradictions[:5])
        prompt = (
            f"You are a concise forensic analyst summarizing timeline contradictions for investigators.\n"
            f"Case: {case['title']} | Suspect: {case['suspect_name']} | Verdict: {verdict}\n"
            f"Top findings:\n{bullet_list}\n"
            f"Write one crisp 3-sentence courtroom-neutral executive summary."
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
        req = urllib.request.Request(
            url,
            data=json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            return payload["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        return None
