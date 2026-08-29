"""Live enrichment from FIRST EPSS, CISA KEV, and NVD. Scoring formula is untouched."""

from __future__ import annotations

import json
import logging
import threading
import time
import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import httpx

import db
import scoring
import gemini
from envutil import (
    gemini_key_configured,
    live_mode_enabled,
    nvd_api_key,
    nvd_key_configured,
    redact,
)

log = logging.getLogger("owlert.enrichment")

BASE_DIR = Path(__file__).resolve().parent
CACHE_DIR = BASE_DIR / "cache"
KEV_DISK_CACHE = CACHE_DIR / "kev_cache.json"
KEV_SNAPSHOT = BASE_DIR / "kev_snapshot.json"

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL_DEFAULT = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36"
)
NVD_UA = "Owlert/1.2 (vulnerability-prioritization; academic)"
TIMEOUT_EPSS = 10.0
TIMEOUT_NVD = 10.0
TIMEOUT_KEV = 20.0
NVD_MIN_DELAY = 0.7
EPSS_CVE_PARAM_LIMIT = 1900
TTL_KEV = 24 * 3600
TTL_EPSS = 24 * 3600
TTL_NVD = 7 * 24 * 3600

PROV_UPLOADED = "uploaded"
PROV_NVD = "NVD (live)"
PROV_EPSS = "EPSS (live)"
PROV_EPSS_DATED = "EPSS (dated)"
PROV_KEV_LIVE = "KEV (live)"
PROV_KEV_CACHED = "KEV (cached)"
PROV_KEV_SNAPSHOT = "KEV (snapshot)"

_lock = threading.Lock()
_kev_ids: set[str] = set()
_kev_tier = "fallback"
_kev_fetched_at: Optional[str] = None
_last_nvd_monotonic = 0.0
_nvd_request_times: list[str] = []

_status: dict[str, Any] = {
    "running": False,
    "run_id": 0,
    "phase": "idle",
    "message": "",
    "nvd_done": 0,
    "nvd_total": 0,
    "prefer_live": False,
    "hits": {"kev": 0, "epss": 0, "nvd": 0},
    "misses": {"kev": 0, "epss": 0, "nvd": 0},
    "sources": {
        "kev": {"tier": "fallback", "last_fetch": None, "message": ""},
        "epss": {"tier": "idle", "last_fetch": None, "message": ""},
        "nvd": {"tier": "idle", "last_fetch": None, "message": "", "failed": 0, "ok": 0},
    },
}


def compute_rising_risk(on_kev: bool, epss: float, epss_previous: Optional[float]) -> bool:
    if on_kev or epss_previous is None:
        return False
    return (epss - epss_previous) >= 0.10


def kev_ids() -> set[str]:
    with _lock:
        return set(_kev_ids)


def kev_tier_label() -> str:
    with _lock:
        return _kev_tier


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _bump(kind: str, hit: bool) -> None:
    bucket = "hits" if hit else "misses"
    with _lock:
        _status[bucket][kind] = int(_status[bucket].get(kind, 0)) + 1


def _set_source(name: str, **fields: Any) -> None:
    with _lock:
        src = _status["sources"].setdefault(name, {})
        src.update(fields)


def status_snapshot() -> dict[str, Any]:
    with _lock:
        sources = json.loads(json.dumps(_status["sources"]))
        kev_src = sources.get("kev", {})
        kev_src["tier"] = _kev_tier
        kev_src["last_fetch"] = _kev_fetched_at
        return {
            "live_mode": live_mode_enabled(),
            "nvd_key_configured": nvd_key_configured(),
            "running": _status["running"],
            "run_id": _status["run_id"],
            "phase": _status["phase"],
            "message": _status["message"],
            "nvd_done": _status["nvd_done"],
            "nvd_total": _status["nvd_total"],
            "prefer_live": _status["prefer_live"],
            "hits": dict(_status["hits"]),
            "misses": dict(_status["misses"]),
            "sources": sources,
            "kev_tier": _kev_tier,
            "nvd_request_times": list(_nvd_request_times[-50:]),
            "gemini_key_configured": gemini_key_configured(),
            "gemini": gemini.status_public(),
        }


def load_snapshot_ids() -> set[str]:
    with KEV_SNAPSHOT.open(encoding="utf-8") as f:
        data = json.load(f)
    return {str(cve).strip().upper() for cve in data}


def _read_disk_kev() -> Optional[tuple[set[str], str]]:
    try:
        payload = json.loads(KEV_DISK_CACHE.read_text(encoding="utf-8"))
        ids = {str(x).strip().upper() for x in payload.get("cve_ids") or []}
        fetched = str(payload.get("fetched_at") or "")
        if ids and fetched:
            return ids, fetched
    except (OSError, json.JSONDecodeError, TypeError):
        return None
    return None


def _write_disk_kev(ids: set[str], fetched_at: str) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    KE_DISK = {
        "fetched_at": fetched_at,
        "cve_ids": sorted(ids),
    }
    KE_DISK_PATH = KE_DISK_CACHE
    KE_DISK_PATH.write_text(json.dumps(KE_DISK), encoding="utf-8")


def _parse_kev_payload(payload: Any) -> set[str]:
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(vulns, list):
        raise ValueError("KEV feed missing vulnerabilities list")
    ids = set()
    for item in vulns:
        if isinstance(item, dict) and item.get("cveID"):
            ids.add(str(item["cveID"]).strip().upper())
    if not ids:
        raise ValueError("KEV feed contained no CVE IDs")
    return ids


def _http_get(url: str, timeout: float, headers: Optional[dict[str, str]] = None) -> httpx.Response:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        return client.get(url, headers=hdrs)


def kev_feed_url() -> str:
    return os.environ.get("KEV_FEED_URL", KEV_URL_DEFAULT).strip() or KEV_URL_DEFAULT


def fetch_kev_live(force: bool = False) -> tuple[set[str], str]:
    """Return (ids, tier) after trying live → disk cache → snapshot."""
    global _kev_ids, _kev_tier, _kev_fetched_at

    cached_row, hit = db.cache_get("kev", "catalog", TTL_KEV)
    if hit and cached_row and not force:
        ids = {str(x).upper() for x in cached_row.get("cve_ids") or []}
        fetched = str(cached_row.get("fetched_at") or _now_iso())
        if ids:
            _bump("kev", True)
            with _lock:
                _kev_ids, _kev_tier, _kev_fetched_at = ids, "cached", fetched
            _set_source("kev", tier="cached", last_fetch=fetched, message="SQLite cache")
            return ids, "cached"
    _bump("kev", False)

    try:
        resp = _http_get(kev_feed_url(), TIMEOUT_KEV)
        if resp.status_code != 200:
            raise RuntimeError(f"KEV HTTP {resp.status_code}")
        ids = _parse_kev_payload(resp.json())
        fetched = _now_iso()
        db.cache_put("kev", "catalog", {"cve_ids": sorted(ids), "fetched_at": fetched})
        _write_disk_kev(ids, fetched)
        with _lock:
            _kev_ids, _kev_tier, _kev_fetched_at = ids, "live", fetched
        _set_source("kev", tier="live", last_fetch=fetched, message="CISA feed")
        log.info("KEV live catalog loaded (%s IDs)", len(ids))
        return ids, "live"
    except Exception as exc:
        log.warning("KEV live fetch failed: %s", redact(str(exc)))

    disk = _read_disk_kev()
    if disk:
        ids, fetched = disk
        with _lock:
            _kev_ids, _kev_tier, _kev_fetched_at = ids, "cached", fetched
        _set_source(
            "kev",
            tier="cached",
            last_fetch=fetched,
            message="Disk cache after live failure",
        )
        return ids, "cached"

    ids = load_snapshot_ids()
    with _lock:
        _kev_ids, _kev_tier, _kev_fetched_at = ids, "fallback", None
    _set_source(
        "kev",
        tier="fallback",
        last_fetch=None,
        message="Bundled kev_snapshot.json",
    )
    return ids, "fallback"


def use_snapshot() -> None:
    global _kev_ids, _kev_tier, _kev_fetched_at
    ids = load_snapshot_ids()
    with _lock:
        _kev_ids, _kev_tier, _kev_fetched_at = ids, "fallback", None
    _set_source("kev", tier="fallback", last_fetch=None, message="Bundled snapshot")


def init_nvd_status() -> None:
    if not live_mode_enabled():
        return
    if nvd_key_configured():
        _set_source("nvd", tier="idle", last_fetch=None, message="Key configured", failed=0, ok=0)
    else:
        _set_source(
            "nvd",
            tier="failed",
            last_fetch=None,
            message="NVD API key not configured — see README",
            failed=0,
            ok=0,
        )


def init_kev() -> None:
    init_nvd_status()
    if live_mode_enabled():
        fetch_kev_live(force=False)
    else:
        use_snapshot()


def refresh_kev() -> dict[str, Any]:
    ids, tier = fetch_kev_live(force=True)
    return {"tier": tier, "count": len(ids)}


def _epss_batches(cves: list[str]) -> list[list[str]]:
    batches: list[list[str]] = []
    current: list[str] = []
    length = 0
    for cve in cves:
        extra = len(cve) + (1 if current else 0)
        if current and length + extra > EPSS_CVE_PARAM_LIMIT:
            batches.append(current)
            current = [cve]
            length = len(cve)
        else:
            current.append(cve)
            length += extra
    if current:
        batches.append(current)
    return batches


def _parse_epss_payload(payload: Any) -> dict[str, float]:
    out: dict[str, float] = {}
    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("EPSS response missing data array")
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve = str(row.get("cve") or "").strip().upper()
        try:
            score = float(row.get("epss"))
        except (TypeError, ValueError):
            continue
        if cve:
            out[cve] = score
    return out


def fetch_epss(cves: list[str], dated: Optional[str] = None) -> dict[str, float]:
    """Batch EPSS lookup. dated is YYYY-MM-DD for t-30d. Cache per CVE."""
    source = "epss_dated" if dated else "epss"
    ttl = TTL_EPSS
    result: dict[str, float] = {}
    missing: list[str] = []
    for cve in cves:
        key = f"{cve}|{dated}" if dated else cve
        payload, hit = db.cache_get(source, key, ttl)
        if hit and payload is not None and "epss" in payload:
            _bump("epss", True)
            result[cve] = float(payload["epss"])
        else:
            _bump("epss", False)
            missing.append(cve)

    if not missing:
        if result:
            _set_source(
                "epss",
                tier="cached",
                last_fetch=_now_iso(),
                message="Cache hit",
            )
        return result

    live_any = False
    failed = False
    for batch in _epss_batches(missing):
        params = "cve=" + ",".join(batch)
        url = f"{EPSS_URL}?{params}"
        if dated:
            url += f"&date={dated}"
        try:
            resp = _http_get(url, TIMEOUT_EPSS)
            if resp.status_code != 200:
                raise RuntimeError(f"EPSS HTTP {resp.status_code}")
            parsed = _parse_epss_payload(resp.json())
            live_any = True
            fetched = _now_iso()
            for cve in batch:
                if cve in parsed:
                    result[cve] = parsed[cve]
                    key = f"{cve}|{dated}" if dated else cve
                    db.cache_put(source, key, {"epss": parsed[cve], "fetched_at": fetched})
        except Exception as exc:
            failed = True
            log.warning("EPSS fetch failed: %s", redact(str(exc)))

    if live_any:
        _set_source("epss", tier="live", last_fetch=_now_iso(), message="FIRST.org")
    elif result:
        _set_source("epss", tier="cached", last_fetch=_now_iso(), message="Partial cache")
    else:
        _set_source(
            "epss",
            tier="failed" if failed else "fallback",
            last_fetch=None,
            message="Using uploaded EPSS values",
        )
    return result


def _nvd_wait() -> None:
    global _last_nvd_monotonic
    now = time.monotonic()
    wait = NVD_MIN_DELAY - (now - _last_nvd_monotonic)
    if wait > 0:
        time.sleep(wait)
    _last_nvd_monotonic = time.monotonic()


def _extract_nvd(payload: dict[str, Any]) -> dict[str, Any]:
    vulns = payload.get("vulnerabilities") or []
    if not vulns or not isinstance(vulns[0], dict):
        raise ValueError("NVD response missing vulnerability")
    cve = vulns[0].get("cve") or {}
    description = None
    for desc in cve.get("descriptions") or []:
        if str(desc.get("lang", "")).lower().startswith("en"):
            description = str(desc.get("value") or "")
            break
    metrics = cve.get("metrics") or {}
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        if items and isinstance(items[0], dict):
            score = (items[0].get("cvssData") or {}).get("baseScore")
            if score is not None:
                break
    fallback = gemini.nvd_title_fallback(description or "") if description else None
    return {
        "cvss": float(score) if score is not None else None,
        "title": fallback or None,
        "description": description or None,
    }


def _nvd_get(cve_id: str) -> httpx.Response:
    """One CVE lookup. Key is sent only as the apiKey header, never in the URL."""
    headers = {
        "User-Agent": NVD_UA,
        "Accept": "application/json",
        "apiKey": nvd_api_key(),
    }
    url = f"{NVD_URL}?cveId={cve_id}"
    last: Optional[httpx.Response] = None
    for attempt in range(2):
        with httpx.Client(timeout=TIMEOUT_NVD, follow_redirects=True) as client:
            last = client.get(url, headers=headers)
        if last.status_code == 200:
            return last
        if last.status_code in {403, 429, 503} and attempt == 0:
            time.sleep(1.5)
            continue
        return last
    return last


def fetch_nvd(cve_id: str) -> tuple[Optional[dict[str, Any]], str]:
    """Return (data, tier) where tier is live, cached, or failed."""
    payload, hit = db.cache_get("nvd", cve_id, TTL_NVD)
    if hit and payload:
        _bump("nvd", True)
        payload = dict(payload)
        desc = payload.get("description") or payload.get("title")
        if desc:
            payload["title"] = gemini.nvd_title_fallback(str(desc))
        return payload, "cached"
    _bump("nvd", False)

    if not nvd_key_configured():
        return None, "failed"

    _nvd_wait()
    stamp = datetime.now(timezone.utc).isoformat()
    with _lock:
        _nvd_request_times.append(stamp)
    log.info("NVD request %s at %s", cve_id, stamp)
    try:
        resp = _nvd_get(cve_id)
        if resp.status_code != 200:
            raise RuntimeError(f"NVD HTTP {resp.status_code}")
        extracted = _extract_nvd(resp.json())
        extracted["fetched_at"] = stamp
        db.cache_put("nvd", cve_id, extracted)
        return extracted, "live"
    except Exception as exc:
        log.warning("NVD fetch failed for %s: %s", cve_id, redact(str(exc)))
        return None, "failed"


def _should_fill(uploaded: bool, prefer_live: bool) -> bool:
    if prefer_live:
        return True
    return not uploaded


def run_enrichment() -> None:
    with _lock:
        _status["phase"] = "kev"
        _status["message"] = "Updating KEV flags…"
        _status["nvd_done"] = 0
        _status["nvd_total"] = 0
        _status["hits"] = {"kev": 0, "epss": 0, "nvd": 0}
        _status["misses"] = {"kev": 0, "epss": 0, "nvd": 0}
        prefer_live = db.get_setting("prefer_live") == "1"
        _status["prefer_live"] = prefer_live

    try:
        ids, kev_tier = fetch_kev_live(force=False)
        kev_prov = {
            "live": PROV_KEV_LIVE,
            "cached": PROV_KEV_CACHED,
            "fallback": PROV_KEV_SNAPSHOT,
        }.get(kev_tier, PROV_KEV_SNAPSHOT)

        rows = db.iter_vulnerabilities()
        for row in rows:
            on_kev = row["cve_id"].upper() in ids
            prov = dict(row.get("provenance") or {})
            prov["on_kev"] = kev_prov
            db.update_vuln(
                row["id"],
                {
                    "on_kev": on_kev,
                    "provenance": prov,
                },
            )

        with _lock:
            _status["phase"] = "epss"
            _status["message"] = "Fetching EPSS current and t−30d…"

        cves = [r["cve_id"].upper() for r in db.iter_vulnerabilities()]
        unique = list(dict.fromkeys(cves))
        current = fetch_epss(unique, dated=None)
        dated_str = (date.today() - timedelta(days=30)).isoformat()
        previous = fetch_epss(unique, dated=dated_str)

        rows = db.iter_vulnerabilities()
        for row in rows:
            cve = row["cve_id"].upper()
            prov = dict(row.get("provenance") or {})
            updates: dict[str, Any] = {"provenance": prov}
            if cve in current and _should_fill(row.get("epss_uploaded"), prefer_live):
                updates["epss"] = current[cve]
                prov["epss"] = PROV_EPSS
            if cve in previous and _should_fill(
                row.get("epss_previous_uploaded"), prefer_live
            ):
                updates["epss_previous"] = previous[cve]
                prov["epss_previous"] = PROV_EPSS_DATED
            db.update_vuln(row["id"], updates)

        rows = db.iter_vulnerabilities()
        nvd_targets = []
        for row in rows:
            need_cvss = _should_fill(row.get("cvss_uploaded"), prefer_live)
            need_title = not row.get("title_uploaded")
            if need_cvss or need_title:
                nvd_targets.append(row)

        with _lock:
            _status["phase"] = "nvd"
            _status["nvd_total"] = len(nvd_targets)
            _status["nvd_done"] = 0
            _status["message"] = f"Enriching 0/{len(nvd_targets)} from NVD…"
            _status["sources"]["nvd"]["failed"] = 0
            _status["sources"]["nvd"]["ok"] = 0

        live_ok = 0
        cached_ok = 0
        failed = 0
        key_missing = not nvd_key_configured()
        key_msg = "NVD API key not configured — see README"
        if key_missing:
            _set_source("nvd", tier="failed", last_fetch=None, message=key_msg, failed=0, ok=0)

        for row in nvd_targets:
            data, tier = fetch_nvd(row["cve_id"].upper())
            prov = dict(row.get("provenance") or {})
            updates: dict[str, Any] = {"provenance": prov}
            if data:
                if data.get("cvss") is not None and _should_fill(
                    row.get("cvss_uploaded"), prefer_live
                ):
                    updates["cvss"] = data["cvss"]
                    prov["cvss"] = PROV_NVD
                if not row.get("title_uploaded"):
                    raw_desc = data.get("description") or data.get("title") or ""
                    if raw_desc:
                        updates["title"] = gemini.nvd_title_fallback(str(raw_desc))
                        prov["title"] = gemini.PROV_TITLE_NVD
                if tier == "live":
                    live_ok += 1
                else:
                    cached_ok += 1
                with _lock:
                    _status["sources"]["nvd"]["ok"] = live_ok + cached_ok
            else:
                failed += 1
                with _lock:
                    _status["sources"]["nvd"]["failed"] = failed
            db.update_vuln(row["id"], updates)
            with _lock:
                _status["nvd_done"] += 1
                done = _status["nvd_done"]
                total = _status["nvd_total"]
                _status["message"] = f"Enriching {done}/{total} from NVD…"

        nvd_msg = ""
        if key_missing:
            nvd_tier = "failed"
            nvd_msg = key_msg
        elif not nvd_targets:
            nvd_tier = "idle"
            nvd_msg = "No NVD lookups needed"
        elif live_ok:
            nvd_tier = "live"
        elif cached_ok:
            nvd_tier = "cached"
        else:
            nvd_tier = "failed"
        if failed and not key_missing:
            nvd_msg = f"{failed} failed, using uploaded values"
        _set_source(
            "nvd",
            tier=nvd_tier,
            last_fetch=_now_iso() if (live_ok or cached_ok) else None,
            message=nvd_msg,
            failed=failed,
            ok=live_ok + cached_ok,
        )

        if gemini_key_configured():
            with _lock:
                _status["phase"] = "titles"
                _status["message"] = "Generating AI titles…"
            try:
                gemini.apply_ai_titles()
            except Exception as exc:
                log.warning("AI titles failed: %s", redact(str(exc)))

        rows = db.iter_vulnerabilities()
        for row in rows:
            db.recompute_score(row["id"])
        db.record_stats_snapshot()

        with _lock:
            _status["phase"] = "done"
            if key_missing:
                _status["message"] = f"Enrichment complete. {key_msg}"
            else:
                _status["message"] = "Enrichment complete"
    except Exception as exc:
        log.exception("Enrichment failed: %s", redact(str(exc)))
        with _lock:
            _status["phase"] = "error"
            _status["message"] = f"Enrichment error: {redact(str(exc))}"
    finally:
        with _lock:
            _status["running"] = False


def start_enrichment() -> Optional[int]:
    with _lock:
        if _status["running"]:
            return None
        _status["run_id"] = int(_status.get("run_id") or 0) + 1
        _status["running"] = True
        _status["phase"] = "starting"
        _status["message"] = "Starting enrichment…"
        run_id = _status["run_id"]
    thread = threading.Thread(target=run_enrichment, daemon=True)
    thread.start()
    return run_id
