"""Multi-format forensic evidence parser.

Supports:
- Structured JSON arrays/objects (SMS, Uber receipts, Wi-Fi logs, Photo EXIF)
- CSV spreadsheets with smart column aliasing
- Unstructured TXT / LOG exports (WhatsApp/SMS threads, router DHCP logs, Uber text receipts)
- Real JPEG/PNG image binaries using Pillow EXIF extraction (GPS, DateTime, Camera, Tamper hints)
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime
from typing import Any

from PIL import ExifTags, Image

from .db import compute_sha256

# Named landmark dictionary for text-based geo-grounding when raw GPS is absent
KNOWN_LOCATIONS: dict[str, tuple[str, float, float]] = {
    "home": ("Suspect Residence", 40.7580, -73.9855),
    "apartment": ("Suspect Residence", 40.7580, -73.9855),
    "bed": ("Suspect Residence", 40.7580, -73.9855),
    "asleep": ("Suspect Residence", 40.7580, -73.9855),
    "nightowl": ("NightOwl Coffee Roasters (Brooklyn)", 40.6602, -73.9690),
    "coffee shop": ("NightOwl Coffee Roasters (Brooklyn)", 40.6602, -73.9690),
    "cafe": ("NightOwl Coffee Roasters (Brooklyn)", 40.6602, -73.9690),
    "vault": ("Meridian Vault & Storage", 40.6501, -73.9496),
    "warehouse": ("Pier 44 Harbor Warehouse", 40.6782, -74.0124),
    "airport": ("JFK Terminal 4", 40.6413, -73.7781),
    "office": ("Vanguard Tower HQ", 40.7527, -73.9772),
    "hq": ("Vanguard Tower HQ", 40.7527, -73.9772),
    "hotel": ("Grand Meridian Hotel", 40.7614, -73.9776),
    "soho": ("Osteria Luna (SoHo)", 40.7233, -74.0030),
    "beach": ("Rockaway Beach Boardwalk", 40.5835, -73.8165),
}

ALIBI_CLAIM_PATTERNS = [
    (re.compile(r"\b(asleep|sleeping|in bed|passed out|fell asleep|sleeping tight)\b", re.I), "SLEEPING_AT_HOME"),
    (re.compile(r"\b(at home|still home|never left|staying in|home all night|couch|watching netflix)\b", re.I), "AT_HOME"),
    (re.compile(r"\b(at the office|still at work|working late|at hq|in a meeting)\b", re.I), "AT_WORK"),
    (re.compile(r"\b(at dinner|restaurant|having dinner|with friends|soho)\b", re.I), "SOCIAL_DINNER"),
    (re.compile(r"\b(at the beach|on the ferry|out of town|in jersey|at the hotel)\b", re.I), "REMOTE_LOCATION"),
    (re.compile(r"\b(phone died|battery dead|no signal|offline|airplane mode)\b", re.I), "DEVICE_OFFLINE_CLAIM"),
]

SOURCE_TYPE_MAP = {
    "SMS": "SMS",
    "TEXT": "SMS",
    "MSG": "SMS",
    "MESSAGE": "SMS",
    "WHATSAPP": "SMS",
    "IMESSAGE": "SMS",
    "UBER": "UBER",
    "LYFT": "UBER",
    "RIDE": "UBER",
    "TRANSIT": "UBER",
    "RECEIPT": "UBER",
    "WIFI": "WIFI",
    "WI-FI": "WIFI",
    "NETWORK": "WIFI",
    "ROUTER": "WIFI",
    "DHCP": "WIFI",
    "CELL": "WIFI",
    "PHOTO": "PHOTO",
    "IMAGE": "PHOTO",
    "EXIF": "PHOTO",
    "CAMERA": "PHOTO",
    "IMG": "PHOTO",
}

RELIABILITY_BY_SOURCE = {
    "WIFI": (0.96, "VERY_HIGH"),
    "UBER": (0.94, "VERY_HIGH"),
    "PHOTO": (0.88, "HIGH"),
    "CELL": (0.92, "VERY_HIGH"),
    "BADGE": (0.97, "VERY_HIGH"),
    "SMS": (0.62, "SELF_REPORTED"),
}


def normalize_source_type(raw: str | None, fallback_hint: str = "") -> str:
    candidate = (raw or "").strip().upper()
    if candidate in SOURCE_TYPE_MAP:
        return SOURCE_TYPE_MAP[candidate]
    hint = fallback_hint.lower()
    if any(k in hint for k in ("uber", "lyft", "ride", "pickup", "dropoff", "fare")):
        return "UBER"
    if any(k in hint for k in ("wi-fi", "wifi", "bssid", "ssid", "mac", "dhcp", "ap-", "connected to", "probe")):
        return "WIFI"
    if any(k in hint for k in ("exif", "photo", "jpg", "jpeg", "png", "img_", "camera", "shutter")):
        return "PHOTO"
    return "SMS"


def detect_alibi_claim(text: str, source_type: str) -> tuple[bool, str | None]:
    if source_type != "SMS":
        return (False, None)
    for pattern, category in ALIBI_CLAIM_PATTERNS:
        if pattern.search(text):
            return (True, category)
    return (False, None)


def parse_timestamp(raw: str | None, default_date: str = "2026-11-14") -> str:
    """Parse flexible date/time formats into clean ISO-8601 local forensic timestamp."""
    if not raw:
        return f"{default_date}T00:00:00"
    s = str(raw).strip().replace("Z", "")
    # Direct ISO check
    for fmt in (
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y:%m:%d %H:%M:%S",  # EXIF format
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%Y-%m-%d %I:%M %p",
        "%Y-%m-%d %I:%M:%S %p",
    ):
        try:
            return datetime.strptime(s, fmt).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass

    # Time-only format like "2:14 AM" or "02:14"
    for fmt in ("%I:%M %p", "%I:%M:%S %p", "%H:%M:%S", "%H:%M"):
        try:
            t = datetime.strptime(s.upper(), fmt)
            return f"{default_date}T{t.strftime('%H:%M:%S')}"
        except ValueError:
            pass

    # Regex fallback for embedded ISO datetime
    m = re.search(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)", s)
    if m:
        hms = m.group(2) if len(m.group(2)) == 8 else f"{m.group(2)}:00"
        return f"{m.group(1)}T{hms}"

    return f"{default_date}T00:00:00"


def infer_location(
    text: str,
    home_location: str = "Suspect Residence",
    home_lat: float = 40.7580,
    home_lon: float = -73.9855,
) -> tuple[str | None, float | None, float | None]:
    low = text.lower()
    if any(k in low for k in ("at home", "asleep", "in bed", "still home", "my place", "apartment", "never left")):
        return (home_location, home_lat, home_lon)
    for keyword, (label, lat, lon) in KNOWN_LOCATIONS.items():
        if keyword in low:
            return (label, lat, lon)
    return (None, None, None)


def _extract_lat_lon_from_text(text: str) -> tuple[float | None, float | None]:
    m = re.search(r"(-?\d{1,2}\.\d{3,})\s*[,; ]\s*(-?\d{1,3}\.\d{3,})", text)
    if m:
        lat, lon = float(m.group(1)), float(m.group(2))
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            return (lat, lon)
    return (None, None)


def _dms_to_decimal(dms: Any, ref: str) -> float | None:
    try:
        def _val(x: Any) -> float:
            if hasattr(x, "numerator"):
                return float(x.numerator) / float(x.denominator)
            if isinstance(x, tuple) and len(x) == 2:
                return float(x[0]) / float(x[1])
            return float(x)

        deg = _val(dms[0]) + _val(dms[1]) / 60.0 + _val(dms[2]) / 3600.0
        if ref in ("S", "W"):
            deg = -deg
        return round(deg, 6)
    except Exception:
        return None


def parse_image_exif(
    content_bytes: bytes,
    filename: str,
    home_lat: float = 40.7580,
    home_lon: float = -73.9855,
) -> list[dict[str, Any]]:
    """Extract real EXIF timestamp, GPS coordinates, camera metadata & tampering hints."""
    sha = compute_sha256(content_bytes)
    exif_dict: dict[str, Any] = {}
    img_size = None
    img_format = "IMAGE"
    tamper_flags: list[str] = []

    try:
        with Image.open(io.BytesIO(content_bytes)) as img:
            img_size = f"{img.width}x{img.height}"
            img_format = img.format or "IMAGE"
            raw_exif = img.getexif()
            if raw_exif:
                for tag_id, value in raw_exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    exif_dict[tag_name] = value
                # Check GPS IFD (0x8825)
                try:
                    gps_ifd = raw_exif.get_ifd(0x8825)
                    if gps_ifd:
                        gps_parsed = {}
                        for k, v in gps_ifd.items():
                            gps_parsed[ExifTags.GPSTAGS.get(k, str(k))] = v
                        exif_dict["GPSInfoParsed"] = gps_parsed
                except Exception:
                    pass
                # Check Exif sub-IFD (0x8769)
                try:
                    sub_ifd = raw_exif.get_ifd(0x8769)
                    if sub_ifd:
                        for k, v in sub_ifd.items():
                            tag_name = ExifTags.TAGS.get(k, str(k))
                            exif_dict[tag_name] = v
                except Exception:
                    pass
    except Exception as exc:
        return [
            {
                "source_type": "PHOTO",
                "timestamp": parse_timestamp(None),
                "title": f"Unreadable image: {filename}",
                "content": f"Failed to parse image binary ({exc}).",
                "location_name": None,
                "lat": None,
                "lon": None,
                "confidence": 0.4,
                "reliability_tier": "LOW",
                "is_alibi_claim": False,
                "source_file": filename,
                "sha256_hash": sha,
                "metadata": {"error": str(exc)},
            }
        ]

    dt_raw = exif_dict.get("DateTimeOriginal") or exif_dict.get("DateTimeDigitized") or exif_dict.get("DateTime")
    software = str(exif_dict.get("Software") or "")
    make = str(exif_dict.get("Make") or "")
    model = str(exif_dict.get("Model") or "")

    if not raw_exif:
        tamper_flags.append("EXIF_STRIPPED")
    if any(editor in software.lower() for editor in ("photoshop", "gimp", "lightroom", "canva", "edited")):
        tamper_flags.append(f"EDITED_WITH_{software.upper()}")

    lat, lon = None, None
    gps = exif_dict.get("GPSInfoParsed") or {}
    if "GPSLatitude" in gps and "GPSLongitude" in gps:
        lat = _dms_to_decimal(gps["GPSLatitude"], str(gps.get("GPSLatitudeRef", "N")))
        lon = _dms_to_decimal(gps["GPSLongitude"], str(gps.get("GPSLongitudeRef", "W")))

    ts = parse_timestamp(str(dt_raw) if dt_raw else None)
    camera_label = f"{make} {model}".strip() or "Unknown Camera"
    location_label = f"GPS ({lat:.4f}, {lon:.4f})" if (lat is not None and lon is not None) else "No GPS Tag"

    details = [f"Image {filename} ({img_format} {img_size})", f"Camera: {camera_label}"]
    if dt_raw:
        details.append(f"EXIF Capture Time: {dt_raw}")
    else:
        details.append("EXIF Capture Time: MISSING")
    if lat is not None and lon is not None:
        details.append(f"GPS: {lat:.5f}, {lon:.5f}")
    if tamper_flags:
        details.append(f"Forensic Flags: {', '.join(tamper_flags)}")

    return [
        {
            "source_type": "PHOTO",
            "timestamp": ts,
            "title": f"Photo EXIF · {filename}",
            "content": " | ".join(details),
            "location_name": location_label if lat is not None else None,
            "lat": lat,
            "lon": lon,
            "confidence": 0.92 if (dt_raw and lat is not None) else (0.72 if dt_raw else 0.55),
            "reliability_tier": "HIGH" if not tamper_flags else "TAMPER_SUSPECT",
            "is_alibi_claim": False,
            "claim_category": None,
            "raw_payload": json.dumps(
                {
                    "filename": filename,
                    "format": img_format,
                    "size": img_size,
                    "camera": camera_label,
                    "software": software,
                    "datetime_original": str(dt_raw) if dt_raw else None,
                    "lat": lat,
                    "lon": lon,
                    "tamper_flags": tamper_flags,
                }
            ),
            "source_file": filename,
            "sha256_hash": sha,
            "metadata": {
                "format": img_format,
                "dimensions": img_size,
                "camera": camera_label,
                "software": software,
                "tamper_flags": tamper_flags,
                "exif_present": bool(exif_dict),
            },
        }
    ]


def _normalize_record(
    rec: dict[str, Any],
    filename: str,
    home_location: str,
    home_lat: float,
    home_lon: float,
    default_date: str,
) -> dict[str, Any]:
    # Flexible key aliasing
    def pick(*keys: str) -> Any:
        lowered = {str(k).lower().strip(): v for k, v in rec.items()}
        for k in keys:
            if k.lower() in lowered and lowered[k.lower()] not in (None, ""):
                return lowered[k.lower()]
        return None

    content = str(pick("content", "message", "text", "body", "details", "description", "note", "ssid") or "").strip()
    title = str(pick("title", "subject", "event", "label", "summary", "network", "pickup") or "").strip()
    raw_type = pick("source_type", "type", "source", "category", "kind", "channel")
    source_type = normalize_source_type(str(raw_type) if raw_type else None, f"{filename} {title} {content}")

    if not title:
        prefix = {"SMS": "Message", "UBER": "Uber Trip", "WIFI": "Wi-Fi Log", "PHOTO": "Photo EXIF"}.get(
            source_type, "Event"
        )
        title = f"{prefix}: {content[:42]}" if content else prefix
    if not content:
        content = title

    raw_ts = pick("timestamp", "time", "datetime", "date_time", "created_at", "captured_at", "date")
    ts = parse_timestamp(str(raw_ts) if raw_ts else None, default_date=default_date)

    loc_name = pick("location_name", "location", "place", "address", "venue", "ap_location", "dropoff", "pickup")
    lat_raw = pick("lat", "latitude", "gps_lat")
    lon_raw = pick("lon", "lng", "longitude", "gps_lon")
    lat = float(lat_raw) if lat_raw not in (None, "") else None
    lon = float(lon_raw) if lon_raw not in (None, "") else None

    if lat is None or lon is None:
        ext_lat, ext_lon = _extract_lat_lon_from_text(f"{loc_name or ''} {content}")
        if ext_lat is not None and ext_lon is not None:
            lat, lon = ext_lat, ext_lon

    if (lat is None or lon is None) and source_type != "PHOTO":
        inf_loc, inf_lat, inf_lon = infer_location(f"{loc_name or ''} {title} {content}", home_location, home_lat, home_lon)
        if not loc_name and inf_loc:
            loc_name = inf_loc
        if lat is None and inf_lat is not None:
            lat, lon = inf_lat, inf_lon

    default_conf, default_tier = RELIABILITY_BY_SOURCE.get(source_type, (0.85, "HIGH"))
    is_claim, claim_cat = detect_alibi_claim(content, source_type)
    if pick("is_alibi_claim") is not None:
        val = str(pick("is_alibi_claim")).lower()
        is_claim = val in ("true", "1", "yes")

    raw_payload = json.dumps(rec, sort_keys=True, default=str)
    meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
    for extra_key in ("bssid", "ssid", "fare", "driver", "mac", "camera", "sender", "recipient", "ip", "signal_dbm"):
        v = pick(extra_key)
        if v is not None and extra_key not in meta:
            meta[extra_key] = v

    return {
        "source_type": source_type,
        "timestamp": ts,
        "title": title,
        "content": content,
        "location_name": str(loc_name) if loc_name else None,
        "lat": lat,
        "lon": lon,
        "confidence": float(pick("confidence") or default_conf),
        "reliability_tier": str(pick("reliability_tier") or default_tier),
        "is_alibi_claim": is_claim,
        "claim_category": pick("claim_category") or claim_cat,
        "raw_payload": raw_payload,
        "source_file": filename,
        "sha256_hash": compute_sha256(raw_payload),
        "metadata": meta,
    }


def parse_json_text(
    text: str,
    filename: str,
    home_location: str,
    home_lat: float,
    home_lon: float,
    default_date: str,
) -> list[dict[str, Any]]:
    data = json.loads(text)
    if isinstance(data, dict):
        # Support {"events": [...]} or {"records": [...]} or single event object
        for k in ("events", "records", "messages", "logs", "items", "receipts"):
            if isinstance(data.get(k), list):
                data = data[k]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        return []
    return [
        _normalize_record(item, filename, home_location, home_lat, home_lon, default_date)
        for item in data
        if isinstance(item, dict)
    ]


def parse_csv_text(
    text: str,
    filename: str,
    home_location: str,
    home_lat: float,
    home_lon: float,
    default_date: str,
) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text.strip()))
    return [
        _normalize_record(row, filename, home_location, home_lat, home_lon, default_date)
        for row in reader
        if any((v or "").strip() for v in row.values())
    ]


LINE_PATTERNS = [
    # [2026-11-14 02:14:00] WIFI: Connected to NightOwl Wi-Fi ...
    re.compile(
        r"^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?|\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM|am|pm)?)\]?\s*"
        r"(?:(?P<type>[A-Za-z\-]+)\s*[:|\-]\s*)?(?P<body>.+)$"
    ),
    # 02:14 AM | SMS | "I was asleep at home"
    re.compile(
        r"^(?P<ts>[^|]+?)\s*\|\s*(?P<type>[^|]+?)\s*\|\s*(?P<body>.+)$"
    ),
]


def parse_unstructured_text(
    text: str,
    filename: str,
    source_hint: str | None,
    home_location: str,
    home_lat: float,
    home_lon: float,
    default_date: str,
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        matched = None
        for pat in LINE_PATTERNS:
            m = pat.match(line)
            if m:
                matched = m
                break

        if matched:
            gd = matched.groupdict()
            ts_str = gd.get("ts")
            raw_type = source_hint or gd.get("type")
            body = gd.get("body", line).strip()
        else:
            ts_str = None
            raw_type = source_hint
            body = line

        rec: dict[str, Any] = {
            "timestamp": ts_str,
            "source_type": raw_type,
            "content": body,
        }
        # If line contains "SSID:" or "BSSID:" or coordinates, include cleanly
        ssid_m = re.search(r"SSID[:=]\s*['\"]?([^,'\"]+)['\"]?", body, re.I)
        if ssid_m:
            rec["title"] = f"Wi-Fi Connected · {ssid_m.group(1).strip()}"
            rec["source_type"] = "WIFI"
        events.append(_normalize_record(rec, filename, home_location, home_lat, home_lon, default_date))
    return events


def parse_evidence_upload(
    content_bytes: bytes,
    filename: str,
    source_hint: str | None = None,
    home_location: str = "Suspect Residence",
    home_lat: float = 40.7580,
    home_lon: float = -73.9855,
    default_date: str = "2026-11-14",
) -> list[dict[str, Any]]:
    """Universal dispatcher for file uploads or pasted evidence logs."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext in ("jpg", "jpeg", "png", "webp", "tif", "tiff"):
        return parse_image_exif(content_bytes, filename, home_lat, home_lon)

    text = content_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return []

    if ext == "json" or (text.startswith("{") or text.startswith("[")):
        try:
            return parse_json_text(text, filename, home_location, home_lat, home_lon, default_date)
        except json.JSONDecodeError:
            pass

    if ext == "csv" or ("," in text.splitlines()[0] and any(h in text.splitlines()[0].lower() for h in ("timestamp", "time", "message", "source", "location", "lat"))):
        try:
            parsed = parse_csv_text(text, filename, home_location, home_lat, home_lon, default_date)
            if parsed:
                return parsed
        except Exception:
            pass

    return parse_unstructured_text(text, filename, source_hint, home_location, home_lat, home_lon, default_date)
