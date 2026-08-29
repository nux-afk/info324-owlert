"""Owlert FastAPI application: upload, ranking, summaries, exceptions."""

from __future__ import annotations

import csv
import io
import json
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from fastapi import Body, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from envutil import live_mode_enabled, load_dotenv, redact

load_dotenv(Path(__file__).resolve().parent / ".env")

import db
import enrichment
import gemini
import scoring

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
SAMPLE_DIR = BASE_DIR / "sample_data"
KEV_PATH = BASE_DIR / "kev_snapshot.json"

REQUIRED_COLUMNS_OFFLINE = [
    "cve_id",
    "title",
    "cvss",
    "asset_name",
    "asset_criticality",
    "internet_facing",
    "asset_owner",
    "business_unit",
]

REQUIRED_COLUMNS_LIVE = [
    "cve_id",
    "asset_name",
    "asset_criticality",
    "internet_facing",
    "asset_owner",
    "business_unit",
]

BOOL_TRUE = {"true", "yes", "1"}
BOOL_FALSE = {"false", "no", "0"}

# Scanner-export aliases. Keys are canonical; values are human-facing names.
# Matching is case-insensitive after stripping spaces and underscores.
HEADER_ALIASES: dict[str, list[str]] = {
    "cve_id": ["cve_id", "cve", "cve id", "plugin cve"],
    "title": [
        "title",
        "name",
        "plugin name",
        "vulnerability",
        "vulnerability name",
        "synopsis",
    ],
    "cvss": [
        "cvss",
        "cvss score",
        "cvss base score",
        "cvss v3 base score",
        "base score",
        "cvss3",
    ],
    "epss": ["epss", "epss score", "epss probability"],
    "epss_previous": [
        "epss_previous",
        "epss previous",
        "epss prior",
        "epss 30d ago",
    ],
    "asset_name": ["asset_name", "host", "hostname", "ip", "ip address", "asset"],
    "asset_criticality": [
        "asset_criticality",
        "criticality",
        "asset value",
        "business criticality",
    ],
    "internet_facing": [
        "internet_facing",
        "external",
        "internet exposed",
        "public facing",
    ],
    "asset_owner": ["asset_owner", "owner", "assigned to", "team"],
    "business_unit": ["business_unit", "unit", "department", "bu", "org"],
    "first_seen": [
        "first_seen",
        "first seen",
        "detected",
        "discovered",
        "plugin publication date",
        "host start",
        "scan date",
        "appeared",
        "vuln date",
    ],
}


def _alias_norm(value: str) -> str:
    return value.strip().lower().replace(" ", "").replace("_", "")


def _build_alias_lookup() -> dict[str, str]:
    lookup: dict[str, str] = {}
    for canonical, names in HEADER_ALIASES.items():
        lookup[_alias_norm(canonical)] = canonical
        for name in names:
            lookup[_alias_norm(name)] = canonical
    return lookup


ALIAS_LOOKUP = _build_alias_lookup()

app = FastAPI(title="Owlert", version="1.2.0")


def required_columns() -> list[str]:
    if live_mode_enabled():
        return REQUIRED_COLUMNS_LIVE
    return REQUIRED_COLUMNS_OFFLINE


@app.on_event("startup")
def startup() -> None:
    db.init_db()
    enrichment.init_kev()
    thread = threading.Thread(target=_snapshot_loop, name="owlert-history", daemon=True)
    thread.start()


def _snapshot_loop() -> None:
    last = 0.0
    while True:
        time.sleep(10)
        minutes = db.history_interval_minutes()
        if minutes <= 0:
            continue
        now = time.monotonic()
        if last == 0.0:
            last = now
            continue
        if now - last >= minutes * 60:
            try:
                db.record_stats_snapshot()
            except Exception as exc:
                enrichment.log.warning("History snapshot failed: %s", redact(str(exc)))
            last = now


def _norm_key(key: str) -> str:
    return key.strip().lower().replace(" ", "_")


def parse_bool(value: Any, field: str) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        raise ValueError(f"{field} is required")
    text = str(value).strip().lower()
    if text in BOOL_TRUE:
        return True
    if text in BOOL_FALSE:
        return False
    raise ValueError(f"{field} must be true/false, yes/no, or 1/0")


def parse_float(value: Any, field: str, lo: float, hi: float) -> float:
    if value is None or (isinstance(value, str) and value.strip() == ""):
        raise ValueError(f"{field} is required")
    try:
        num = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be a number") from None
    if num < lo or num > hi:
        raise ValueError(f"{field} must be between {lo} and {hi}")
    return num


def parse_int(value: Any, field: str, lo: int, hi: int) -> int:
    if value is None or (isinstance(value, str) and value.strip() == ""):
        raise ValueError(f"{field} is required")
    try:
        if isinstance(value, str) and "." in value.strip():
            fval = float(value)
            if fval != int(fval):
                raise ValueError
            num = int(fval)
        else:
            num = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be an integer") from None
    if num < lo or num > hi:
        raise ValueError(f"{field} must be an integer between {lo} and {hi}")
    return num


def parse_required_str(value: Any, field: str) -> str:
    if value is None:
        raise ValueError(f"{field} is required")
    text = str(value).strip()
    if not text:
        raise ValueError(f"{field} is required")
    return text


def parse_epss(value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, str) and value.strip() == "":
        return 0.0
    return parse_float(value, "epss", 0.0, 1.0)


def parse_epss_previous(value: Any) -> Optional[float]:
    """Optional trend field. Missing, blank, or unusable → no trend data (never skip)."""
    if value is None:
        return None
    if isinstance(value, str) and value.strip() == "":
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num < 0.0 or num > 1.0:
        return None
    return num


def parse_first_seen(value: Any) -> Optional[str]:
    """Optional appearance date. Unusable values are ignored; the row is never skipped."""
    if not _field_present(value):
        return None
    text = str(value).strip()
    if "T" in text:
        text = text.split("T", 1)[0]
    if " " in text:
        text = text.split(" ", 1)[0]
    for fmt, slice_n in (("%Y-%m-%d", 10), ("%m/%d/%Y", 10), ("%Y/%m/%d", 10)):
        chunk = text[:slice_n]
        try:
            return datetime.strptime(chunk, fmt).date().isoformat()
        except ValueError:
            continue
    return None


def compute_rising_risk(on_kev: bool, epss: float, epss_previous: Optional[float]) -> bool:
    return enrichment.compute_rising_risk(on_kev, epss, epss_previous)


def resolve_header(name: str) -> Optional[str]:
    return ALIAS_LOOKUP.get(_alias_norm(name))


def map_headers(raw_headers: list[Any]) -> tuple[dict[str, str], list[str]]:
    """Map original headers to canonical names. First match wins."""
    canon_to_original: dict[str, str] = {}
    mappings: list[str] = []
    for header in raw_headers:
        if header is None:
            continue
        original = str(header).strip()
        if not original:
            continue
        canon = resolve_header(original)
        if canon is None or canon in canon_to_original:
            continue
        canon_to_original[canon] = original
        if _alias_norm(original) != _alias_norm(canon):
            mappings.append(f"Mapped '{original}' → {canon}")
    return canon_to_original, mappings


def remap_record(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in raw.items():
        if key is None:
            continue
        canon = resolve_header(str(key))
        if canon and canon not in out:
            out[canon] = value
    return out


def _field_present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str) and value.strip() == "":
        return False
    return True


def normalize_record(raw: dict[str, Any]) -> dict[str, Any]:
    mapped = remap_record(raw)
    if not mapped:
        mapped = {_norm_key(k): v for k, v in raw.items() if k is not None}
    live = live_mode_enabled()
    cve_id = parse_required_str(mapped.get("cve_id"), "cve_id")

    title_uploaded = _field_present(mapped.get("title"))
    if title_uploaded:
        title = parse_required_str(mapped.get("title"), "title")
    elif live:
        title = cve_id
    else:
        raise ValueError("title is required")

    cvss_uploaded = _field_present(mapped.get("cvss"))
    if cvss_uploaded:
        cvss = parse_float(mapped.get("cvss"), "cvss", 0.0, 10.0)
    elif live:
        cvss = 0.0
    else:
        raise ValueError("cvss is required")

    epss_uploaded = _field_present(mapped.get("epss"))
    epss = parse_epss(mapped.get("epss"))
    epss_previous_uploaded = _field_present(mapped.get("epss_previous"))
    epss_previous = parse_epss_previous(mapped.get("epss_previous"))
    first_seen = parse_first_seen(mapped.get("first_seen"))
    asset_name = parse_required_str(mapped.get("asset_name"), "asset_name")
    asset_criticality = parse_int(
        mapped.get("asset_criticality"), "asset_criticality", 1, 5
    )
    internet_facing = parse_bool(mapped.get("internet_facing"), "internet_facing")
    asset_owner = parse_required_str(mapped.get("asset_owner"), "asset_owner")
    business_unit = parse_required_str(mapped.get("business_unit"), "business_unit")
    kev_set = enrichment.kev_ids()
    on_kev = cve_id.upper() in kev_set
    score, severity, factors = scoring.compute_score(
        cvss, epss, on_kev, asset_criticality, internet_facing
    )
    rising_risk = compute_rising_risk(on_kev, epss, epss_previous)
    kev_tier = enrichment.kev_tier_label()
    kev_prov = {
        "live": enrichment.PROV_KEV_LIVE,
        "cached": enrichment.PROV_KEV_CACHED,
        "fallback": enrichment.PROV_KEV_SNAPSHOT,
    }.get(kev_tier, enrichment.PROV_KEV_SNAPSHOT)
    provenance = {
        "title": enrichment.PROV_UPLOADED if title_uploaded else "",
        "cvss": enrichment.PROV_UPLOADED if cvss_uploaded else "",
        "epss": enrichment.PROV_UPLOADED if epss_uploaded else "",
        "epss_previous": enrichment.PROV_UPLOADED if epss_previous_uploaded else "",
        "on_kev": kev_prov,
    }
    return {
        "cve_id": cve_id,
        "title": title,
        "cvss": cvss,
        "epss": epss,
        "epss_previous": epss_previous,
        "asset_name": asset_name,
        "asset_criticality": asset_criticality,
        "internet_facing": internet_facing,
        "asset_owner": asset_owner,
        "business_unit": business_unit,
        "on_kev": on_kev,
        "priority_score": score,
        "severity": severity,
        "factors": factors,
        "rising_risk": rising_risk,
        "cvss_uploaded": cvss_uploaded,
        "epss_uploaded": epss_uploaded,
        "title_uploaded": title_uploaded,
        "epss_previous_uploaded": epss_previous_uploaded,
        "first_seen": first_seen,
        "provenance": provenance,
    }


def _missing_required(canonical_columns: set[str]) -> Optional[str]:
    for col in required_columns():
        if col not in canonical_columns:
            return col
    return None


def parse_upload(filename: str, text: str) -> tuple[list[dict[str, Any]], list[str]]:
    name = (filename or "").lower()
    stripped = text.lstrip()
    is_json = name.endswith(".json") or stripped.startswith("[") or stripped.startswith("{")
    if is_json:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"File is not parseable JSON: {exc.msg}",
            ) from exc
        if not isinstance(payload, list):
            raise HTTPException(
                status_code=400,
                detail="JSON upload must be an array of records",
            )
        if len(payload) == 0:
            return [], []
        if not isinstance(payload[0], dict):
            raise HTTPException(
                status_code=400,
                detail="JSON upload must be an array of objects",
            )
        canon_to_original, mappings = map_headers(list(payload[0].keys()))
        missing = _missing_required(set(canon_to_original.keys()))
        if missing:
            raise HTTPException(
                status_code=400,
                detail=f"Missing required column: {missing}",
            )
        return payload, mappings

    try:
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            raise HTTPException(
                status_code=400,
                detail="File is not parseable CSV: missing header row",
            )
        fieldnames = [f for f in reader.fieldnames if f is not None]
        canon_to_original, mappings = map_headers(fieldnames)
        missing = _missing_required(set(canon_to_original.keys()))
        if missing:
            raise HTTPException(
                status_code=400,
                detail=f"Missing required column: {missing}",
            )
        return list(reader), mappings
    except HTTPException:
        raise
    except csv.Error as exc:
        raise HTTPException(
            status_code=400,
            detail=f"File is not parseable CSV: {exc}",
        ) from exc


@app.post("/api/upload")
async def upload(
    file: UploadFile = File(...),
    prefer_live: str = Form(default="false"),
) -> dict[str, Any]:
    try:
        raw = await file.read()
        if not raw or not raw.strip():
            raise HTTPException(status_code=400, detail="Uploaded file is empty")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise HTTPException(
                status_code=400,
                detail="File is not valid UTF-8 text (expected CSV or JSON)",
            )

        records, column_mappings = parse_upload(file.filename or "", text)
        db.wipe_vulnerabilities()

        imported: list[dict[str, Any]] = []
        skip_reasons: list[str] = []
        skipped = 0
        name = (file.filename or "").lower()
        stripped = text.lstrip()
        is_json = (
            name.endswith(".json")
            or stripped.startswith("[")
            or stripped.startswith("{")
        )
        start_row = 1 if is_json else 2

        for offset, raw_row in enumerate(records):
            row_num = start_row + offset
            if not isinstance(raw_row, dict):
                skipped += 1
                if len(skip_reasons) < 10:
                    skip_reasons.append(f"Row {row_num}: record is not an object")
                continue
            try:
                imported.append(normalize_record(raw_row))
            except ValueError as exc:
                skipped += 1
                if len(skip_reasons) < 10:
                    skip_reasons.append(f"Row {row_num}: {exc}")

        db.fill_missing_first_seen(imported)
        db.insert_many(imported)
        db.set_setting(
            "prefer_live",
            "1" if str(prefer_live).strip().lower() in BOOL_TRUE else "0",
        )
        return {
            "imported": len(imported),
            "skipped": skipped,
            "skip_reasons": skip_reasons,
            "column_mappings": column_mappings,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Unable to process upload: {exc}",
        ) from exc


def _parse_bool_query(value: Optional[str]) -> bool:
    if value is None or value == "":
        return False
    return value.strip().lower() in BOOL_TRUE


@app.get("/api/vulnerabilities")
def list_vulnerabilities(
    owner: Optional[str] = Query(default=None),
    business_unit: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    kev_only: Optional[str] = Query(default=None),
    rising_only: Optional[str] = Query(default=None),
    sort: str = Query(default="priority_score"),
    order: str = Query(default="desc"),
) -> list[dict[str, Any]]:
    return db.list_vulnerabilities(
        owner=owner or None,
        business_unit=business_unit or None,
        severity=severity or None,
        kev_only=_parse_bool_query(kev_only),
        rising_only=_parse_bool_query(rising_only),
        sort=sort,
        order=order,
    )


@app.get("/api/vulnerabilities/{vuln_id}")
def get_vulnerability(vuln_id: int) -> dict[str, Any]:
    record = db.get_vulnerability(vuln_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return record


@app.get("/api/vulnerabilities/{vuln_id}/summary")
def get_summary(vuln_id: int) -> dict[str, str]:
    record = db.get_vulnerability(vuln_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return {
        "summary": scoring.generate_summary(record),
        "provenance": gemini.PROV_TEMPLATE,
    }


@app.post("/api/vulnerabilities/{vuln_id}/summary/ai")
def get_ai_summary(
    vuln_id: int,
    force_fallback: Optional[str] = Query(default=None),
) -> dict[str, Any]:
    record = db.get_vulnerability(vuln_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    try:
        return gemini.summarize_vulnerability(
            record, force_fallback=_parse_bool_query(force_fallback)
        )
    except Exception as exc:
        enrichment.log.warning("AI summary failed: %s", redact(str(exc)))
        return {
            "summary": scoring.generate_summary(record),
            "provenance": gemini.PROV_FALLBACK,
            "cached": False,
        }


@app.post("/api/vulnerabilities/{vuln_id}/accept")
def accept_risk(vuln_id: int, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    accepted_by = str(payload.get("accepted_by") or "").strip()
    justification = str(payload.get("justification") or "").strip()
    if not accepted_by or not justification:
        raise HTTPException(
            status_code=400,
            detail="accepted_by and justification are required",
        )
    try:
        return db.accept_risk(vuln_id, accepted_by, justification)
    except KeyError:
        raise HTTPException(status_code=404, detail="Vulnerability not found") from None
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@app.delete("/api/vulnerabilities/{vuln_id}/accept")
def revoke_accept(vuln_id: int) -> dict[str, Any]:
    if db.get_vulnerability(vuln_id) is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    revoked = db.revoke_exception(vuln_id)
    if not revoked:
        raise HTTPException(status_code=404, detail="No active exception to revoke")
    return {"revoked": True}


@app.post("/api/vulnerabilities/{vuln_id}/simulate-expiry")
def simulate_expiry(vuln_id: int) -> dict[str, Any]:
    result = db.simulate_expiry(vuln_id)
    if result is None:
        raise HTTPException(status_code=404, detail="No active exception to expire")
    return result


@app.get("/api/exceptions")
def list_exceptions() -> list[dict[str, Any]]:
    return db.list_exceptions()


@app.get("/api/stats")
def get_stats(window: Optional[str] = Query(default=None)) -> dict[str, Any]:
    return db.get_stats(window or db.DEFAULT_WINDOW)


@app.get("/api/reports/export")
def export_report(window: Optional[str] = Query(default=None)) -> Response:
    key = db.normalize_window(window)
    rows = db.list_appeared_in_window(key)
    buf = io.StringIO()
    fields = [
        "cve_id",
        "title",
        "severity",
        "priority_score",
        "cvss",
        "epss",
        "on_kev",
        "rising_risk",
        "first_seen",
        "asset_name",
        "asset_owner",
        "business_unit",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {
                "cve_id": row.get("cve_id"),
                "title": row.get("title"),
                "severity": row.get("severity"),
                "priority_score": row.get("priority_score"),
                "cvss": row.get("cvss"),
                "epss": row.get("epss"),
                "on_kev": "yes" if row.get("on_kev") else "no",
                "rising_risk": "yes" if row.get("rising_risk") else "no",
                "first_seen": row.get("first_seen") or "",
                "asset_name": row.get("asset_name"),
                "asset_owner": row.get("asset_owner"),
                "business_unit": row.get("business_unit"),
            }
        )
    filename = f"owlert-{key}.csv"
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/settings/history")
def set_history_settings(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
    body = payload or {}
    if "interval_minutes" in body:
        try:
            minutes = int(body.get("interval_minutes"))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="interval_minutes must be an integer")
        db.set_history_interval_minutes(minutes)
    return {
        "interval_minutes": db.history_interval_minutes(),
        "windows": list(db.HISTORY_WINDOWS.keys()),
    }


@app.post("/api/owlie/ask")
def owlie_ask(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
    body = payload or {}
    message = str(body.get("message") or "")
    history = body.get("history") if isinstance(body.get("history"), list) else []
    try:
        return gemini.ask_owlie(message, history)
    except Exception as exc:
        enrichment.log.warning("Owlie failed: %s", redact(str(exc)))
        return {"reply": gemini.OWLIE_FALLBACK, "ok": False}


@app.get("/api/enrichment/status")
def enrichment_status() -> dict[str, Any]:
    return enrichment.status_snapshot()


@app.post("/api/enrichment/run")
def enrichment_run(
    prefer_live: Optional[str] = Query(default=None),
) -> dict[str, Any]:
    if not live_mode_enabled():
        raise HTTPException(status_code=400, detail="Live mode is off")
    if prefer_live is not None:
        db.set_setting(
            "prefer_live",
            "1" if prefer_live.strip().lower() in BOOL_TRUE else "0",
        )
    run_id = enrichment.start_enrichment()
    if run_id is None:
        raise HTTPException(status_code=409, detail="Enrichment is already running")
    return {"started": True, "run_id": run_id}


@app.post("/api/enrichment/refresh-kev")
def enrichment_refresh_kev() -> dict[str, Any]:
    if not live_mode_enabled():
        raise HTTPException(status_code=400, detail="Live mode is off")
    return enrichment.refresh_kev()


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/sample_data", StaticFiles(directory=str(SAMPLE_DIR)), name="sample_data")
