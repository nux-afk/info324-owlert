"""SQLite persistence for imported vulnerabilities and risk exceptions."""

from __future__ import annotations

import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import scoring

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vulnrank.db"

ALLOWED_SORT = {"priority_score", "cvss", "epss", "cve_id", "title", "severity"}
ALLOWED_ORDER = {"asc", "desc"}

ACCEPT_DAYS = {"High": 90, "Medium": 180, "Low": 180}
HISTORY_WINDOWS = {"day": 1, "week": 7, "year": 365}
HISTORY_INTERVALS = {0, 15, 60, 360, 1440}
DEFAULT_WINDOW = "week"
FILL_LOOKBACK_DAYS = 30


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                title TEXT NOT NULL,
                cvss REAL NOT NULL,
                epss REAL NOT NULL,
                asset_name TEXT NOT NULL,
                asset_criticality INTEGER NOT NULL,
                internet_facing INTEGER NOT NULL,
                asset_owner TEXT NOT NULL,
                business_unit TEXT NOT NULL,
                on_kev INTEGER NOT NULL,
                priority_score REAL NOT NULL,
                severity TEXT NOT NULL,
                factors TEXT NOT NULL,
                epss_previous REAL,
                rising_risk INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        _ensure_column(conn, "vulnerabilities", "epss_previous", "REAL")
        _ensure_column(
            conn, "vulnerabilities", "rising_risk", "INTEGER NOT NULL DEFAULT 0"
        )
        _ensure_column(conn, "vulnerabilities", "provenance", "TEXT")
        _ensure_column(
            conn, "vulnerabilities", "cvss_uploaded", "INTEGER NOT NULL DEFAULT 1"
        )
        _ensure_column(
            conn, "vulnerabilities", "epss_uploaded", "INTEGER NOT NULL DEFAULT 0"
        )
        _ensure_column(
            conn, "vulnerabilities", "title_uploaded", "INTEGER NOT NULL DEFAULT 1"
        )
        _ensure_column(
            conn,
            "vulnerabilities",
            "epss_previous_uploaded",
            "INTEGER NOT NULL DEFAULT 0",
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_cache (
                source TEXT NOT NULL,
                key TEXT NOT NULL,
                payload TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                PRIMARY KEY (source, key)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS exceptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_id INTEGER NOT NULL,
                accepted_by TEXT NOT NULL,
                justification TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vuln_score ON vulnerabilities(priority_score DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vuln_owner ON vulnerabilities(asset_owner)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vuln_unit ON vulnerabilities(business_unit)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stats_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                captured_at TEXT NOT NULL,
                total INTEGER NOT NULL,
                high_priority INTEGER NOT NULL,
                kev_count INTEGER NOT NULL
            )
            """
        )
        _ensure_column(conn, "vulnerabilities", "first_seen", "TEXT")
        conn.commit()


def wipe_vulnerabilities() -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM exceptions")
        conn.execute("DELETE FROM vulnerabilities")
        conn.execute("DELETE FROM stats_history")
        conn.commit()


def insert_many(rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    payload = [
        (
            r["cve_id"],
            r["title"],
            r["cvss"],
            r["epss"],
            r["asset_name"],
            r["asset_criticality"],
            1 if r["internet_facing"] else 0,
            r["asset_owner"],
            r["business_unit"],
            1 if r["on_kev"] else 0,
            r["priority_score"],
            r["severity"],
            json.dumps(r["factors"]),
            r.get("epss_previous"),
            1 if r.get("rising_risk") else 0,
            json.dumps(r.get("provenance") or {}),
            1 if r.get("cvss_uploaded") else 0,
            1 if r.get("epss_uploaded") else 0,
            1 if r.get("title_uploaded") else 0,
            1 if r.get("epss_previous_uploaded") else 0,
            r.get("first_seen"),
        )
        for r in rows
    ]
    with get_conn() as conn:
        conn.executemany(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, cvss, epss, asset_name, asset_criticality,
                internet_facing, asset_owner, business_unit, on_kev,
                priority_score, severity, factors, epss_previous, rising_risk,
                provenance, cvss_uploaded, epss_uploaded, title_uploaded,
                epss_previous_uploaded, first_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            payload,
        )
        conn.commit()
    record_stats_snapshot()


def refresh_exceptions(conn: sqlite3.Connection) -> None:
    today = date.today().isoformat()
    conn.execute(
        """
        UPDATE exceptions
        SET status = 'expired'
        WHERE status = 'active' AND expires_at < ?
        """,
        (today,),
    )


def _active_exception_ids(conn: sqlite3.Connection) -> set[int]:
    rows = conn.execute(
        "SELECT DISTINCT vuln_id FROM exceptions WHERE status = 'active'"
    ).fetchall()
    return {int(r["vuln_id"]) for r in rows}


def _latest_exceptions(conn: sqlite3.Connection) -> dict[int, sqlite3.Row]:
    rows = conn.execute(
        """
        SELECT e.* FROM exceptions e
        INNER JOIN (
            SELECT vuln_id, MAX(id) AS max_id FROM exceptions GROUP BY vuln_id
        ) latest ON e.id = latest.max_id
        """
    ).fetchall()
    return {int(r["vuln_id"]): r for r in rows}


def _rising_message(epss: float, previous: float) -> str:
    delta = epss - previous
    return (
        f"EPSS {delta:+.2f} over last period — rising before KEV confirmation."
    )


def _row_to_dict(
    row: sqlite3.Row,
    include_factors: bool = False,
    latest_exc: Optional[sqlite3.Row] = None,
    has_active: bool = False,
) -> dict[str, Any]:
    epss_previous = row["epss_previous"]
    epss = row["epss"]
    rising = bool(row["rising_risk"])
    data = {
        "id": row["id"],
        "cve_id": row["cve_id"],
        "title": row["title"],
        "cvss": row["cvss"],
        "epss": epss,
        "epss_previous": epss_previous,
        "epss_delta": None
        if epss_previous is None
        else round(float(epss) - float(epss_previous), 4),
        "asset_name": row["asset_name"],
        "asset_criticality": row["asset_criticality"],
        "internet_facing": bool(row["internet_facing"]),
        "asset_owner": row["asset_owner"],
        "business_unit": row["business_unit"],
        "on_kev": bool(row["on_kev"]),
        "priority_score": row["priority_score"],
        "severity": row["severity"],
        "rising_risk": rising,
        "rising_message": _rising_message(float(epss), float(epss_previous))
        if rising and epss_previous is not None
        else None,
        "exception_expired": bool(
            latest_exc is not None
            and latest_exc["status"] == "expired"
            and not has_active
        ),
        "has_active_exception": has_active,
        "cvss_uploaded": bool(row["cvss_uploaded"]) if "cvss_uploaded" in row.keys() else True,
        "epss_uploaded": bool(row["epss_uploaded"]) if "epss_uploaded" in row.keys() else False,
        "title_uploaded": bool(row["title_uploaded"]) if "title_uploaded" in row.keys() else True,
        "epss_previous_uploaded": bool(row["epss_previous_uploaded"])
        if "epss_previous_uploaded" in row.keys()
        else False,
        "first_seen": row["first_seen"] if "first_seen" in row.keys() else None,
        "provenance": {},
    }
    try:
        raw_prov = row["provenance"] if "provenance" in row.keys() else None
        data["provenance"] = json.loads(raw_prov) if raw_prov else {}
    except (TypeError, json.JSONDecodeError):
        data["provenance"] = {}
    if include_factors:
        data["factors"] = json.loads(row["factors"])
    return data


def list_vulnerabilities(
    owner: Optional[str] = None,
    business_unit: Optional[str] = None,
    severity: Optional[str] = None,
    kev_only: bool = False,
    rising_only: bool = False,
    sort: str = "priority_score",
    order: str = "desc",
) -> list[dict[str, Any]]:
    sort_col = sort if sort in ALLOWED_SORT else "priority_score"
    order_dir = order.lower() if order and order.lower() in ALLOWED_ORDER else "desc"

    clauses: list[str] = []
    params: list[Any] = []
    if owner:
        clauses.append("asset_owner = ?")
        params.append(owner)
    if business_unit:
        clauses.append("business_unit = ?")
        params.append(business_unit)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if kev_only:
        clauses.append("on_kev = 1")
    if rising_only:
        clauses.append("rising_risk = 1")

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM vulnerabilities {where} ORDER BY {sort_col} {order_dir}, id ASC"
    with get_conn() as conn:
        refresh_exceptions(conn)
        conn.commit()
        active_ids = _active_exception_ids(conn)
        latest = _latest_exceptions(conn)
        rows = conn.execute(sql, params).fetchall()
    result = []
    for r in rows:
        vid = int(r["id"])
        if vid in active_ids:
            continue
        result.append(
            _row_to_dict(
                r,
                include_factors=False,
                latest_exc=latest.get(vid),
                has_active=False,
            )
        )
    return result


def get_vulnerability(vuln_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as conn:
        refresh_exceptions(conn)
        conn.commit()
        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)
        ).fetchone()
        if row is None:
            return None
        active_ids = _active_exception_ids(conn)
        latest = _latest_exceptions(conn)
        has_active = vuln_id in active_ids
        data = _row_to_dict(
            row,
            include_factors=True,
            latest_exc=latest.get(vuln_id),
            has_active=has_active,
        )
        data["can_accept"] = row["severity"] != "Critical" and not has_active
        if row["severity"] == "Critical":
            data["accept_disabled_reason"] = (
                "Critical findings must be remediated, not accepted."
            )
        else:
            data["accept_disabled_reason"] = None
        if has_active:
            exc = latest.get(vuln_id)
            if exc is not None:
                data["active_exception"] = _exception_to_dict(conn, exc)
        return data


def _exception_to_dict(
    conn: sqlite3.Connection, exc: sqlite3.Row
) -> dict[str, Any]:
    today = date.today()
    expires = date.fromisoformat(exc["expires_at"])
    days_remaining = (expires - today).days
    vuln = conn.execute(
        "SELECT * FROM vulnerabilities WHERE id = ?", (exc["vuln_id"],)
    ).fetchone()
    payload = {
        "id": exc["id"],
        "vuln_id": exc["vuln_id"],
        "accepted_by": exc["accepted_by"],
        "justification": exc["justification"],
        "accepted_at": exc["accepted_at"],
        "expires_at": exc["expires_at"],
        "status": exc["status"],
        "days_remaining": days_remaining,
    }
    if vuln is not None:
        payload.update(
            {
                "cve_id": vuln["cve_id"],
                "title": vuln["title"],
                "severity": vuln["severity"],
                "priority_score": vuln["priority_score"],
                "asset_name": vuln["asset_name"],
                "asset_owner": vuln["asset_owner"],
                "business_unit": vuln["business_unit"],
            }
        )
    return payload


def list_exceptions() -> list[dict[str, Any]]:
    with get_conn() as conn:
        refresh_exceptions(conn)
        conn.commit()
        rows = conn.execute(
            "SELECT * FROM exceptions ORDER BY id DESC"
        ).fetchall()
        return [_exception_to_dict(conn, r) for r in rows]


def accept_risk(
    vuln_id: int, accepted_by: str, justification: str
) -> dict[str, Any]:
    with get_conn() as conn:
        refresh_exceptions(conn)
        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)
        ).fetchone()
        if row is None:
            raise KeyError("not found")
        if row["severity"] == "Critical":
            raise PermissionError(
                "Critical findings must be remediated, not accepted."
            )
        days = ACCEPT_DAYS.get(row["severity"])
        if days is None:
            raise PermissionError(
                "Critical findings must be remediated, not accepted."
            )
        existing = conn.execute(
            """
            SELECT id FROM exceptions
            WHERE vuln_id = ? AND status = 'active'
            """,
            (vuln_id,),
        ).fetchone()
        if existing:
            raise ValueError("This vulnerability already has an active exception")
        today = date.today()
        expires = today + timedelta(days=days)
        cur = conn.execute(
            """
            INSERT INTO exceptions (
                vuln_id, accepted_by, justification, accepted_at, expires_at, status
            ) VALUES (?, ?, ?, ?, ?, 'active')
            """,
            (
                vuln_id,
                accepted_by,
                justification,
                today.isoformat(),
                expires.isoformat(),
            ),
        )
        conn.commit()
        exc = conn.execute(
            "SELECT * FROM exceptions WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
        return _exception_to_dict(conn, exc)


def revoke_exception(vuln_id: int) -> bool:
    with get_conn() as conn:
        refresh_exceptions(conn)
        cur = conn.execute(
            """
            DELETE FROM exceptions
            WHERE vuln_id = ? AND status = 'active'
            """,
            (vuln_id,),
        )
        conn.commit()
        return cur.rowcount > 0


def simulate_expiry(vuln_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as conn:
        refresh_exceptions(conn)
        yesterday = (date.today() - timedelta(days=1)).isoformat()
        cur = conn.execute(
            """
            UPDATE exceptions
            SET expires_at = ?, status = 'expired'
            WHERE vuln_id = ? AND status = 'active'
            """,
            (yesterday, vuln_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        exc = conn.execute(
            """
            SELECT * FROM exceptions
            WHERE vuln_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (vuln_id,),
        ).fetchone()
        return _exception_to_dict(conn, exc)


def normalize_window(window: Optional[str]) -> str:
    key = str(window or DEFAULT_WINDOW).strip().lower()
    return key if key in HISTORY_WINDOWS else DEFAULT_WINDOW


def history_interval_minutes() -> int:
    try:
        value = int(get_setting("history_interval_minutes", "0") or "0")
    except ValueError:
        return 0
    return value if value in HISTORY_INTERVALS else 0


def set_history_interval_minutes(minutes: int) -> int:
    value = minutes if minutes in HISTORY_INTERVALS else 0
    set_setting("history_interval_minutes", str(value))
    return value


def _parse_seen_date(value: Any) -> Optional[date]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if "T" in text:
        text = text.split("T", 1)[0]
    if " " in text:
        text = text.split(" ", 1)[0]
    text = text[:10]
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def fill_missing_first_seen(rows: list[dict[str, Any]]) -> None:
    """Stamp missing appearance dates across a lookback so charts are not one day."""
    missing = [row for row in rows if not row.get("first_seen")]
    if not missing:
        return
    today = date.today()
    n = len(missing)
    span = max(1, FILL_LOOKBACK_DAYS - 1)
    for i, row in enumerate(missing):
        if n == 1:
            offset = 0
        else:
            offset = round(span * (1 - (i / (n - 1))))
        row["first_seen"] = (today - timedelta(days=offset)).isoformat()


def _window_start(window: str, today: Optional[date] = None) -> date:
    today = today or date.today()
    days = HISTORY_WINDOWS[normalize_window(window)]
    return today - timedelta(days=days - 1)


def _month_end(year: int, month: int) -> date:
    if month == 12:
        return date(year, 12, 31)
    return date(year, month + 1, 1) - timedelta(days=1)


def _chart_dates(window: str) -> list[date]:
    today = date.today()
    key = normalize_window(window)
    if key == "year":
        dates: list[date] = []
        year, month = today.year, today.month
        for _ in range(12):
            dates.append(_month_end(year, month))
            month -= 1
            if month == 0:
                month = 12
                year -= 1
        dates.reverse()
        dates[-1] = today
        return dates
    days = 14 if key == "day" else 7
    start = today - timedelta(days=days - 1)
    return [start + timedelta(days=i) for i in range(days)]


def appearance_history(window: str = DEFAULT_WINDOW) -> list[dict[str, Any]]:
    """Cumulative queue size by first_seen. Scores are never recomputed."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT first_seen, priority_score, on_kev
            FROM vulnerabilities
            """
        ).fetchall()
    items = []
    for row in rows:
        seen = _parse_seen_date(row["first_seen"]) or date.today()
        items.append(
            (
                seen,
                float(row["priority_score"] or 0),
                bool(row["on_kev"]),
            )
        )
    points = []
    for when in _chart_dates(window):
        total = 0
        high_priority = 0
        kev_count = 0
        for seen, score, on_kev in items:
            if seen <= when:
                total += 1
                if score >= 50:
                    high_priority += 1
                if on_kev:
                    kev_count += 1
        points.append(
            {
                "captured_at": when.isoformat(),
                "total": total,
                "high_priority": high_priority,
                "kev_count": kev_count,
            }
        )
    return points


def count_appeared_in_window(window: str = DEFAULT_WINDOW) -> int:
    start = _window_start(window)
    today = date.today()
    with get_conn() as conn:
        rows = conn.execute("SELECT first_seen FROM vulnerabilities").fetchall()
    count = 0
    for row in rows:
        seen = _parse_seen_date(row["first_seen"]) or today
        if start <= seen <= today:
            count += 1
    return count


def list_appeared_in_window(window: str = DEFAULT_WINDOW) -> list[dict[str, Any]]:
    start = _window_start(window)
    today = date.today()
    with get_conn() as conn:
        refresh_exceptions(conn)
        conn.commit()
        latest = _latest_exceptions(conn)
        active_ids = _active_exception_ids(conn)
        rows = conn.execute(
            "SELECT * FROM vulnerabilities ORDER BY first_seen ASC, id ASC"
        ).fetchall()
    out = []
    for row in rows:
        seen = _parse_seen_date(row["first_seen"]) or today
        if seen < start or seen > today:
            continue
        data = _row_to_dict(
            row,
            include_factors=False,
            latest_exc=latest.get(int(row["id"])),
            has_active=int(row["id"]) in active_ids,
        )
        out.append(data)
    return out


def get_stats(window: str = DEFAULT_WINDOW) -> dict[str, Any]:
    with get_conn() as conn:
        refresh_exceptions(conn)
        conn.commit()
        active_ids = _active_exception_ids(conn)
        total = conn.execute("SELECT COUNT(*) AS n FROM vulnerabilities").fetchone()["n"]
        kev_count = conn.execute(
            "SELECT COUNT(*) AS n FROM vulnerabilities WHERE on_kev = 1"
        ).fetchone()["n"]
        rising_risk_count = conn.execute(
            "SELECT COUNT(*) AS n FROM vulnerabilities WHERE rising_risk = 1"
        ).fetchone()["n"]
        active_exceptions = conn.execute(
            "SELECT COUNT(*) AS n FROM exceptions WHERE status = 'active'"
        ).fetchone()["n"]
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS n FROM vulnerabilities GROUP BY severity"
        ).fetchall()
        owners = [
            r["asset_owner"]
            for r in conn.execute(
                "SELECT DISTINCT asset_owner FROM vulnerabilities ORDER BY asset_owner"
            )
        ]
        units = [
            r["business_unit"]
            for r in conn.execute(
                "SELECT DISTINCT business_unit FROM vulnerabilities ORDER BY business_unit"
            )
        ]
        all_rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for r in sev_rows:
        if r["severity"] in counts:
            counts[r["severity"]] = r["n"]

    cvss_only = 0
    risk_queue = 0
    kev_total = 0
    kev_in_risk = 0
    for r in all_rows:
        vid = int(r["id"])
        in_queue = vid not in active_ids
        if r["cvss"] >= 7.0:
            cvss_only += 1
        if r["on_kev"]:
            kev_total += 1
        if in_queue and r["priority_score"] >= 50:
            risk_queue += 1
            if r["on_kev"]:
                kev_in_risk += 1

    if cvss_only == 0:
        reduction_pct = 0.0
    else:
        reduction_pct = round((1 - (risk_queue / cvss_only)) * 100, 1)
    kev_retention = (
        round(100.0 * kev_in_risk / kev_total, 1) if kev_total else 100.0
    )

    avg_score = 0.0
    if all_rows:
        avg_score = round(
            sum(float(r["priority_score"]) for r in all_rows) / len(all_rows), 1
        )

    history = appearance_history(window)
    window_new = count_appeared_in_window(window)

    return {
        "total": total,
        "counts_by_severity": counts,
        "kev_count": kev_count,
        "rising_risk_count": rising_risk_count,
        "active_exceptions": active_exceptions,
        "owners": owners,
        "business_units": units,
        "avg_score": avg_score,
        "history": history,
        "window": normalize_window(window),
        "window_days": HISTORY_WINDOWS[normalize_window(window)],
        "window_new": window_new,
        "history_interval_minutes": history_interval_minutes(),
        "roi": {
            "cvss_only_queue": cvss_only,
            "risk_queue": risk_queue,
            "reduction_pct": reduction_pct,
            "kev_retention": kev_retention,
        },
    }


def record_stats_snapshot() -> None:
    with get_conn() as conn:
        refresh_exceptions(conn)
        total = conn.execute("SELECT COUNT(*) AS n FROM vulnerabilities").fetchone()["n"]
        kev_count = conn.execute(
            "SELECT COUNT(*) AS n FROM vulnerabilities WHERE on_kev = 1"
        ).fetchone()["n"]
        high_priority = conn.execute(
            """
            SELECT COUNT(*) AS n FROM vulnerabilities
            WHERE priority_score >= 50
            """
        ).fetchone()["n"]
        captured = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        conn.execute(
            """
            INSERT INTO stats_history (captured_at, total, high_priority, kev_count)
            VALUES (?, ?, ?, ?)
            """,
            (captured, total, high_priority, kev_count),
        )
        conn.commit()


def get_setting(key: str, default: str = "") -> str:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT value FROM app_settings WHERE key = ?", (key,)
        ).fetchone()
    return str(row["value"]) if row else default


def set_setting(key: str, value: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        conn.commit()


def cache_get(source: str, key: str, ttl_seconds: int) -> tuple[Optional[dict[str, Any]], bool]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload, fetched_at FROM api_cache WHERE source = ? AND key = ?",
            (source, key),
        ).fetchone()
    if row is None:
        return None, False
    try:
        fetched = datetime.fromisoformat(row["fetched_at"])
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - fetched).total_seconds()
        if age > ttl_seconds:
            return None, False
        return json.loads(row["payload"]), True
    except (TypeError, ValueError, json.JSONDecodeError):
        return None, False


def cache_put(source: str, key: str, payload: dict[str, Any]) -> None:
    fetched = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO api_cache (source, key, payload, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(source, key) DO UPDATE SET
                payload = excluded.payload,
                fetched_at = excluded.fetched_at
            """,
            (source, key, json.dumps(payload), fetched),
        )
        conn.commit()


def iter_vulnerabilities() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM vulnerabilities ORDER BY id").fetchall()
    return [_row_to_dict(r, include_factors=True) for r in rows]


def update_vuln(vuln_id: int, fields: dict[str, Any]) -> None:
    allowed = {
        "title",
        "cvss",
        "epss",
        "epss_previous",
        "on_kev",
        "priority_score",
        "severity",
        "factors",
        "rising_risk",
        "provenance",
    }
    assignments = []
    values: list[Any] = []
    for key, value in fields.items():
        if key not in allowed:
            continue
        if key == "on_kev":
            values.append(1 if value else 0)
        elif key == "rising_risk":
            values.append(1 if value else 0)
        elif key == "factors":
            values.append(json.dumps(value) if not isinstance(value, str) else value)
        elif key == "provenance":
            values.append(json.dumps(value) if not isinstance(value, str) else value)
        else:
            values.append(value)
        assignments.append(f"{key} = ?")
    if not assignments:
        return
    values.append(vuln_id)
    with get_conn() as conn:
        conn.execute(
            f"UPDATE vulnerabilities SET {', '.join(assignments)} WHERE id = ?",
            values,
        )
        conn.commit()


def recompute_score(vuln_id: int) -> None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)
        ).fetchone()
        if row is None:
            return
        cvss = float(row["cvss"])
        epss = float(row["epss"])
        on_kev = bool(row["on_kev"])
        crit = int(row["asset_criticality"])
        inet = bool(row["internet_facing"])
        prev = row["epss_previous"]
        score, severity, factors = scoring.compute_score(cvss, epss, on_kev, crit, inet)
        rising = False
        if (not on_kev) and prev is not None:
            rising = (epss - float(prev)) >= 0.10
        conn.execute(
            """
            UPDATE vulnerabilities
            SET priority_score = ?, severity = ?, factors = ?, rising_risk = ?
            WHERE id = ?
            """,
            (score, severity, json.dumps(factors), 1 if rising else 0, vuln_id),
        )
        conn.commit()

