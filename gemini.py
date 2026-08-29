"""On-demand Gemini summaries and batched title generation. Never scores."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

import httpx

import db
import scoring
from envutil import (
    gemini_api_key,
    gemini_key_configured,
    nvd_api_key,
    nvd_key_configured,
    redact,
)

log = logging.getLogger("owlert.gemini")

GEMINI_MODEL = "gemini-3.6-flash"  # swap here if generateContent 404s on an older flash id
GEMINI_URL = (
    f"https://generativelanguage.googleapis.com/v1beta/models/"
    f"{GEMINI_MODEL}:generateContent"
)
TIMEOUT_SECONDS = 15.0
MIN_INTERVAL_SECONDS = 4.0
TTL_SECONDS = 7 * 24 * 3600
TTL_NVD_RECENT = 3600
TITLE_CHUNK = 20
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_UA = "Owlert/1.2 (vulnerability-prioritization; academic)"

SOURCE_SUMMARY = "gemini_summary"
SOURCE_TITLE = "gemini_title"

PROV_AI = "AI (Gemini)"
PROV_TEMPLATE = "Template"
PROV_FALLBACK = "Template (AI validation failed)"
PROV_TITLE_AI = "AI title"
PROV_TITLE_NVD = "NVD description (truncated)"

FORBIDDEN = ("minor", "low risk", "low-risk", "not urgent", "no immediate")

SUMMARY_PROMPT = """You are writing a 3-4 sentence executive summary of a security vulnerability
for a non-technical business audience.

Hard rules:
- Your first word MUST be exactly "{BAND}:" (uppercase, with the colon).
- Never downplay or soften the severity. Words like "minor", "low risk",
  or "not urgent" are forbidden unless the band is LOW.
- If KEV is yes, you must state that active exploitation is confirmed via
  CISA's Known Exploited Vulnerabilities catalog.
- Mention the exploitation probability of {EPSS_PCT}%, the affected asset
  and its owner, and end with exactly: "Recommended action: remediate
  within {WINDOW}."
- Plain text only. No markdown. Maximum 100 words.

Data: CVE={CVE_ID} | Title={TITLE} | Severity band={BAND} | CVSS={CVSS} |
EPSS={EPSS} | KEV={yes/no} | Internet-facing={yes/no} | Asset={ASSET} |
Owner={OWNER} | Business unit={UNIT}"""

RETRY_SUFFIX = "Your previous answer violated the rules. Follow every rule exactly."

TITLE_PROMPT_HEADER = """For each CVE below, write a short title of at most 8 words naming the
product and the vulnerability type. Example: "Windows Print Spooler
Remote Code Execution".

Respond with ONLY a JSON object mapping cve_id to title. No markdown,
no commentary.
"""

_lock = threading.Lock()
_last_request_monotonic = 0.0
_request_times: list[str] = []
_cache_hits = 0
_cache_misses = 0


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _today() -> str:
    return date.today().isoformat()


def _calls_today() -> int:
    stored_day = db.get_setting("gemini_calls_date", "")
    if stored_day != _today():
        return 0
    try:
        return int(db.get_setting("gemini_calls_today", "0") or 0)
    except ValueError:
        return 0


def _bump_calls() -> None:
    today = _today()
    stored_day = db.get_setting("gemini_calls_date", "")
    count = 0
    if stored_day == today:
        try:
            count = int(db.get_setting("gemini_calls_today", "0") or 0)
        except ValueError:
            count = 0
    db.set_setting("gemini_calls_date", today)
    db.set_setting("gemini_calls_today", str(count + 1))


def status_public() -> dict[str, Any]:
    with _lock:
        times = list(_request_times[-50:])
        hits = _cache_hits
        misses = _cache_misses
    return {
        "key_configured": gemini_key_configured(),
        "model": GEMINI_MODEL,
        "calls_today": _calls_today(),
        "cache_hits": hits,
        "cache_misses": misses,
        "request_times": times,
    }


def strip_fences(text: str) -> str:
    t = (text or "").strip()
    if "```" not in t:
        return t
    parts = t.split("```")
    if len(parts) >= 2:
        inner = parts[1].strip()
        if inner.lower().startswith("json"):
            inner = inner[4:].lstrip()
        return inner.strip() or t
    return t


def nvd_title_fallback(description: str) -> str:
    text = " ".join(str(description or "").split())
    if not text:
        return ""
    if len(text) <= 80:
        return text
    return text[:80] + "…"


def _word_count(text: str) -> int:
    return len(text.split())


def validate_summary(text: str, band: str, on_kev: bool) -> bool:
    cleaned = strip_fences(text).strip()
    if not cleaned:
        return False
    prefix = f"{band.upper()}:"
    if not cleaned.startswith(prefix):
        return False
    if _word_count(cleaned) > 120:
        return False
    if on_kev:
        lowered = cleaned
        if "Known Exploited" not in lowered and "KEV" not in lowered:
            return False
    if band.lower() != "low":
        hay = cleaned.lower()
        if any(phrase in hay for phrase in FORBIDDEN):
            return False
    return True


def valid_title(title: Any) -> bool:
    if not isinstance(title, str):
        return False
    text = title.strip()
    if not text:
        return False
    if len(text) > 60:
        return False
    if "\n" in text or "\r" in text:
        return False
    return True


def build_summary_prompt(record: dict[str, Any]) -> str:
    band = str(record.get("severity") or "")
    kev = "yes" if record.get("on_kev") else "no"
    inet = "yes" if record.get("internet_facing") else "no"
    window = scoring.SUMMARY_WINDOW.get(band, scoring.SUMMARY_WINDOW["Low"])
    filled = SUMMARY_PROMPT
    replacements = {
        "{BAND}": band.upper(),
        "{EPSS_PCT}": scoring.epss_percent_number(float(record.get("epss") or 0)),
        "{WINDOW}": window,
        "{CVE_ID}": str(record.get("cve_id") or ""),
        "{TITLE}": str(record.get("title") or ""),
        "{CVSS}": f"{float(record.get('cvss') or 0):.1f}",
        "{EPSS}": str(record.get("epss")),
        "{ASSET}": str(record.get("asset_name") or ""),
        "{OWNER}": str(record.get("asset_owner") or ""),
        "{UNIT}": str(record.get("business_unit") or ""),
    }
    for token, value in replacements.items():
        filled = filled.replace(token, value)
    filled = filled.replace("KEV={yes/no}", f"KEV={kev}")
    filled = filled.replace("Internet-facing={yes/no}", f"Internet-facing={inet}")
    return filled


def _extract_text(payload: Any) -> str:
    try:
        candidates = payload.get("candidates") or []
        content = (candidates[0] or {}).get("content") or {}
        parts = content.get("parts") or []
        texts = []
        for part in parts:
            if isinstance(part, dict) and part.get("text"):
                texts.append(str(part["text"]))
        return "\n".join(texts)
    except (AttributeError, IndexError, TypeError):
        return ""


def _wait_spacing() -> None:
    global _last_request_monotonic
    with _lock:
        now = time.monotonic()
        wait = MIN_INTERVAL_SECONDS - (now - _last_request_monotonic)
        last = _last_request_monotonic
    if last > 0 and wait > 0:
        time.sleep(wait)
    with _lock:
        _last_request_monotonic = time.monotonic()
        _request_times.append(_now_iso())


def _post(
    prompt: str,
    timeout: float = TIMEOUT_SECONDS,
    web: bool = False,
    wait_on_429: bool = True,
) -> Optional[httpx.Response]:
    if not gemini_key_configured():
        return None
    headers = {
        "x-goog-api-key": gemini_api_key(),
        "Content-Type": "application/json",
    }
    body: dict[str, Any] = {"contents": [{"parts": [{"text": prompt}]}]}
    if web:
        body["tools"] = [{"google_search": {}}]
    try:
        _wait_spacing()
        _bump_calls()
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.post(GEMINI_URL, headers=headers, json=body)
        if web and resp.status_code == 400:
            body.pop("tools", None)
            _wait_spacing()
            _bump_calls()
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                resp = client.post(GEMINI_URL, headers=headers, json=body)
        if resp.status_code == 429 and wait_on_429:
            time.sleep(10)
            retry_body = dict(body)
            if web:
                retry_body.pop("tools", None)
            _wait_spacing()
            _bump_calls()
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                resp = client.post(GEMINI_URL, headers=headers, json=retry_body)
        return resp
    except Exception as exc:
        log.warning("Gemini request failed: %s", redact(str(exc)))
        return None


def generate_text(
    prompt: str,
    timeout: float = TIMEOUT_SECONDS,
    web: bool = False,
    wait_on_429: bool = True,
) -> Optional[str]:
    resp = _post(prompt, timeout=timeout, web=web, wait_on_429=wait_on_429)
    if resp is None:
        return None
    if resp.status_code != 200:
        log.warning("Gemini HTTP %s", resp.status_code)
        return None
    try:
        payload = resp.json()
    except Exception as exc:
        log.warning("Gemini JSON error: %s", redact(str(exc)))
        return None
    text = strip_fences(_extract_text(payload)).strip()
    return text or None


def _cache_key(record: dict[str, Any]) -> str:
    return f"{str(record.get('cve_id') or '').upper()}|{record.get('severity')}"


def _template_payload(record: dict[str, Any], provenance: str, cached: bool) -> dict[str, Any]:
    return {
        "summary": scoring.generate_summary(record),
        "provenance": provenance,
        "cached": cached,
    }


def summarize_vulnerability(
    record: dict[str, Any], force_fallback: bool = False
) -> dict[str, Any]:
    """Always returns a summary. AI never changes scores."""
    global _cache_hits, _cache_misses
    if force_fallback:
        return _template_payload(record, PROV_FALLBACK, False)
    if not gemini_key_configured():
        return _template_payload(record, PROV_TEMPLATE, False)

    key = _cache_key(record)
    cached, hit = db.cache_get(SOURCE_SUMMARY, key, TTL_SECONDS)
    if hit and cached and cached.get("summary"):
        with _lock:
            _cache_hits += 1
        return {
            "summary": str(cached["summary"]),
            "provenance": PROV_AI,
            "cached": True,
        }
    with _lock:
        _cache_misses += 1

    band = str(record.get("severity") or "")
    on_kev = bool(record.get("on_kev"))
    prompt = build_summary_prompt(record)
    text = generate_text(prompt)
    if text and validate_summary(text, band, on_kev):
        db.cache_put(SOURCE_SUMMARY, key, {"summary": text})
        return {"summary": text, "provenance": PROV_AI, "cached": False}

    retry = generate_text(f"{prompt}\n\n{RETRY_SUFFIX}")
    if retry and validate_summary(retry, band, on_kev):
        db.cache_put(SOURCE_SUMMARY, key, {"summary": retry})
        return {"summary": retry, "provenance": PROV_AI, "cached": False}

    return _template_payload(record, PROV_FALLBACK, False)


def _parse_title_map(raw: str) -> dict[str, str]:
    cleaned = strip_fences(raw)
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start >= 0 and end > start:
            try:
                payload = json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                return {}
        else:
            return {}
    if not isinstance(payload, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in payload.items():
        out[str(key).strip().upper()] = value
    return out


def _apply_title(row: dict[str, Any], title: str, provenance: str) -> None:
    prov = dict(row.get("provenance") or {})
    prov["title"] = provenance
    db.update_vuln(row["id"], {"title": title, "provenance": prov})


def apply_ai_titles() -> dict[str, int]:
    """Fill missing uploaded titles after NVD. Cosmetic only."""
    stats = {"requested": 0, "ai": 0, "fallback": 0, "cached": 0}
    if not gemini_key_configured():
        return stats

    pending: list[tuple[dict[str, Any], str]] = []
    for row in db.iter_vulnerabilities():
        if row.get("title_uploaded"):
            continue
        cve = str(row.get("cve_id") or "").upper()
        payload, _hit = db.cache_get("nvd", cve, TTL_SECONDS)
        desc = ""
        if payload:
            desc = str(payload.get("description") or payload.get("title") or "")
        if not desc:
            continue
        cached, hit = db.cache_get(SOURCE_TITLE, cve, TTL_SECONDS)
        if hit and cached and valid_title(cached.get("title")):
            _apply_title(row, str(cached["title"]).strip(), PROV_TITLE_AI)
            stats["cached"] += 1
            stats["ai"] += 1
            continue
        pending.append((row, desc))

    for offset in range(0, len(pending), TITLE_CHUNK):
        chunk = pending[offset : offset + TITLE_CHUNK]
        lines = []
        for row, desc in chunk:
            snippet = " ".join(desc.split())[:300]
            lines.append(f"{row['cve_id']}: {snippet}")
        prompt = TITLE_PROMPT_HEADER + "\n" + "\n".join(lines)
        stats["requested"] += 1
        raw = generate_text(prompt)
        parsed = _parse_title_map(raw) if raw else {}
        for row, desc in chunk:
            cve = str(row["cve_id"]).upper()
            candidate = parsed.get(cve)
            if valid_title(candidate):
                title = str(candidate).strip()
                db.cache_put(SOURCE_TITLE, cve, {"title": title})
                _apply_title(row, title, PROV_TITLE_AI)
                stats["ai"] += 1
            else:
                fallback = nvd_title_fallback(desc) or str(row.get("title") or cve)
                _apply_title(row, fallback, PROV_TITLE_NVD)
                stats["fallback"] += 1
    return stats


OWLIE_FALLBACK = (
    "Owlie ruffled a feather — the live model did not answer. "
    "Try again in a few seconds. Scores and ranks were not changed."
)

OWLIE_UNCONFIGURED = (
    "Owlie is perched until a Gemini key is configured — see README."
)


def _inventory_snapshot() -> str:
    stats = db.get_stats()
    counts = stats.get("counts_by_severity") or {}
    rows = db.list_vulnerabilities(sort="priority_score", order="desc")[:20]
    lines = [
        (
            f"Total={stats.get('total', 0)} Critical={counts.get('Critical', 0)} "
            f"High={counts.get('High', 0)} Medium={counts.get('Medium', 0)} "
            f"Low={counts.get('Low', 0)} KEV={stats.get('kev_count', 0)} "
            f"Rising Risk={stats.get('rising_risk_count', 0)}"
        ),
        "Scoring (do not recompute): priority_score = 100 * (0.30*cvss/10 + 0.25*epss + 0.25*kev + 0.15*crit/5 + 0.05*inet), rounded to 1 decimal.",
        "Bands: Critical ≥75, High ≥50, Medium ≥25, Low <25. Rising Risk is a flag only.",
        "Top queue (highest score first):",
    ]
    if not rows:
        lines.append("(empty — no scan loaded)")
        return "\n".join(lines)
    for i, row in enumerate(rows, 1):
        title = str(row.get("title") or "")[:80]
        lines.append(
            f"{i}. {row.get('cve_id')} | {title} | {row.get('severity')} | "
            f"score={row.get('priority_score')} | CVSS={row.get('cvss')} | "
            f"EPSS={row.get('epss')} | KEV={'yes' if row.get('on_kev') else 'no'} | "
            f"rising={'yes' if row.get('rising_risk') else 'no'} | "
            f"asset={row.get('asset_name')} | owner={row.get('asset_owner')} | "
            f"unit={row.get('business_unit')}"
        )
    return "\n".join(lines)


_LIVE_HINTS = (
    "recent",
    "latest",
    "newest",
    "this month",
    "this week",
    "today",
    "disclos",
    "published",
    "new cve",
    "new vulnerab",
    "current cve",
    "nvd",
    "cisa alert",
    "in the news",
    "right now",
)


def _needs_live_lookup(text: str) -> bool:
    lowered = text.lower()
    return any(hint in lowered for hint in _LIVE_HINTS)


def _nvd_recent_month(timeout: float = 15.0) -> str:
    """Newest CVEs published recently, cached for an hour."""
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    window_start = max(month_start, now - timedelta(days=3))
    cache_key = f"{now.year}-{now.month:02d}-{now.day:02d}"
    cached, hit = db.cache_get("nvd_recent", cache_key, TTL_NVD_RECENT)
    if hit and cached and cached.get("text"):
        return str(cached["text"])
    if not nvd_key_configured():
        return "(NVD key not configured — use web search for current disclosures)"

    start_s = window_start.strftime("%Y-%m-%dT00:00:00.000")
    end_s = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    headers = {
        "User-Agent": NVD_UA,
        "Accept": "application/json",
        "apiKey": nvd_api_key(),
    }

    def _page(start_index: int, per_page: int) -> dict[str, Any]:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(
                NVD_CVE_URL,
                headers=headers,
                params={
                    "pubStartDate": start_s,
                    "pubEndDate": end_s,
                    "resultsPerPage": per_page,
                    "startIndex": start_index,
                },
            )
        if resp.status_code != 200:
            raise RuntimeError(f"NVD recent HTTP {resp.status_code}")
        return resp.json()

    try:
        probe = _page(0, 1)
        total = int(probe.get("totalResults") or 0)
        rows = list(probe.get("vulnerabilities") or [])
        if total > 1:
            start_index = max(0, total - 40)
            more = _page(start_index, 40)
            rows = list(more.get("vulnerabilities") or [])
        items = []
        seen = set()
        for row in rows:
            cve = (row or {}).get("cve") or {}
            cve_id = str(cve.get("id") or "")
            if not cve_id or cve_id in seen:
                continue
            seen.add(cve_id)
            published = str(cve.get("published") or "")
            desc = ""
            for d in cve.get("descriptions") or []:
                if str(d.get("lang", "")).lower().startswith("en"):
                    desc = " ".join(str(d.get("value") or "").split())[:180]
                    break
            score = None
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                block = metrics.get(key) or []
                if block and isinstance(block[0], dict):
                    score = (block[0].get("cvssData") or {}).get("baseScore")
                    if score is not None:
                        break
            items.append((published, cve_id, score, desc))
        items.sort(key=lambda x: x[0], reverse=True)
        if not items:
            text = (
                f"(NVD returned no publications since {window_start.date().isoformat()})"
            )
        else:
            lines = [
                f"Live NVD publications {window_start.date().isoformat()} → "
                f"{now.date().isoformat()} (newest first, {total} in window):"
            ]
            for published, cve_id, score, desc in items[:15]:
                cvss = f" CVSS={score}" if score is not None else ""
                lines.append(f"- {cve_id} published={published}{cvss} {desc}")
            text = "\n".join(lines)
        db.cache_put("nvd_recent", cache_key, {"text": text})
        return text
    except Exception as exc:
        log.warning("NVD recent failed: %s", redact(str(exc)))
        return "(NVD recent fetch failed — use web search)"


_NVD_BULLET = re.compile(
    r"^(CVE-\d{4}-\d+)\s+published=(\S+)(?:\s+CVSS=(\S+))?\s*(.*)$",
    re.IGNORECASE,
)


def _short_date(value: str) -> str:
    text = str(value or "")
    if "T" in text:
        return text.split("T", 1)[0]
    return text


def _parse_nvd_bullet(line: str) -> Optional[dict[str, Any]]:
    raw = line.strip().lstrip("- ").strip()
    match = _NVD_BULLET.match(raw)
    if not match:
        return None
    cvss_raw = match.group(3)
    cvss: Optional[float] = None
    if cvss_raw:
        try:
            cvss = float(cvss_raw)
        except ValueError:
            cvss = None
    return {
        "cve_id": match.group(1).upper(),
        "published": _short_date(match.group(2)),
        "cvss": cvss,
        "summary": " ".join((match.group(4) or "").split()),
        "source": "live NVD",
    }


def _format_nvd_items(items: list[dict[str, Any]]) -> str:
    lines = [
        "From live NVD (not the Owlert queue). Newest publications this month:",
        "",
    ]
    for item in items:
        cvss = item.get("cvss")
        cvss_txt = f" · CVSS {cvss}" if cvss is not None else ""
        lines.append(f"**{item['cve_id']}**")
        pub = item.get("published") or "unknown date"
        lines.append(f"Published {pub}{cvss_txt}")
        if item.get("summary"):
            lines.append(str(item["summary"]))
        lines.append("")
    lines.append(
        "Say the word if you want Owlie to compare that to the scan queue."
    )
    return "\n".join(lines).strip()


def _owlie_from_nvd(nvd_text: str) -> Optional[dict[str, Any]]:
    """If Gemini is rate-limited, still answer from the live NVD extract."""
    items: list[dict[str, Any]] = []
    for line in nvd_text.splitlines():
        if not line.strip().startswith("- CVE-"):
            continue
        parsed = _parse_nvd_bullet(line)
        if parsed:
            items.append(parsed)
        if len(items) >= 5:
            break
    if not items:
        return None
    return {"reply": _format_nvd_items(items), "ok": True, "items": items}


def ask_owlie(message: str, history: Optional[list[dict[str, str]]] = None) -> dict[str, Any]:
    """Chat about cybersecurity with live lookup. Never writes scores."""
    text = " ".join(str(message or "").split())
    if not text:
        return {"reply": "Who-oo asked? Type a cybersecurity question to begin.", "ok": False}
    if len(text) > 2000:
        text = text[:2000]
    if not gemini_key_configured():
        return {"reply": OWLIE_UNCONFIGURED, "ok": False}

    turns: list[str] = []
    for item in (history or [])[-8:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip().lower()
        body = " ".join(str(item.get("text") or "").split())[:1500]
        if not body:
            continue
        label = "User" if role == "user" else "Owlie"
        turns.append(f"{label}: {body}")
    turns.append(f"User: {text}")

    live = _needs_live_lookup(text)
    if live:
        live_nvd = _nvd_recent_month(timeout=8.0)
        live_note = (
            "You may use Google Search for current disclosures, news, and CISA alerts. "
            "For 'this month' / newest CVEs, prefer the live NVD extract below."
        )
    else:
        live_nvd = (
            "(No live NVD extract for this question. Use the scan queue. "
            "If the user asks for current world disclosures, say you can look that up.)"
        )
        live_note = (
            "Do not use live web search unless the question is about current disclosures. "
            "Answer from the Owlert scan queue and general knowledge."
        )

    prompt = (
        "You are Owlie, mascot of Owlert, a vulnerability prioritization dashboard.\n"
        "Answer questions about cybersecurity, CVEs, CVSS, EPSS, CISA KEV, and this scan queue.\n"
        f"{live_note}\n"
        "Voice: concise, a little owl-flavored, never cute about real risk. Do not downplay severity.\n\n"
        "Hard rules:\n"
        "- Never change, recompute, or override scores, ranks, bands, KEV, or Rising Risk.\n"
        "- Always say whether a CVE is in the Owlert scan queue or from live public sources.\n"
        "- For 'most recent this month', use the live NVD extract and/or web search. "
        "Do not treat the scan queue as the world's newest CVEs.\n"
        "- Quote publication dates from live sources. Never invent dates.\n"
        "- If live lookup fails, say so. If the queue is empty, still answer world questions from live sources.\n"
        "- Stay on cybersecurity. Off-topic: one short redirect back to the perch.\n"
        "- Format for a chat bubble, never a wall of text:\n"
        "  - One short intro sentence, then a blank line.\n"
        "  - One CVE per block: **CVE-ID** on its own line, then "
        "'Published DATE · CVSS x.x' on the next line, then 1-2 sentences.\n"
        "  - Blank line between CVEs. Use - bullets for 3+ short facts.\n"
        "  - Bold CVE IDs. No # headings. No semicolon-separated dumps.\n\n"
        f"Owlert scan queue (local):\n{_inventory_snapshot()}\n\n"
        f"{live_nvd}\n\n"
        "Conversation:\n" + "\n".join(turns) + "\nOwlie:"
    )
    reply = generate_text(
        prompt, timeout=22.0, web=live, wait_on_429=False
    )
    if not reply:
        fallback = _owlie_from_nvd(live_nvd) if live else None
        if fallback:
            return fallback
        return {"reply": OWLIE_FALLBACK, "ok": False}
    return {"reply": reply, "ok": True}
