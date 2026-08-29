# Owlert

Owlert is a prioritization and accountability layer that sits on top of scanner output you already produce. It is **not** a scanner: it ingests a CSV or JSON export, cross-references CVE IDs against a bundled CISA Known Exploited Vulnerabilities (KEV) snapshot, computes a transparent weighted priority score, flags rising exploitation probability, and tracks time-bounded risk exceptions.

## What's Owlert Do?

**Fully auditable scoring** Every point in every score traces to a visible factor; nothing proprietary or opaque.

**Rising Risk early warning** Flags CVEs whose exploitation probability is climbing before KEV confirmation, addressing the known lag in exploit-prediction signals.

**Built-in accountability** Risk acceptance requires a named owner and justification, carries a hard expiration (90 days High / 180 days Medium-Low), and never auto-renews.

**Measurable ROI** The dashboard quantifies, per dataset, how much triage noise risk-based scoring removed while retaining every known-exploited vulnerability.

## Scoring formula

Normalize each input, then combine with fixed weights. Rising Risk is a **flag layer only** and is never an input to this formula.

```
cvss_n = cvss / 10
epss_n = epss                 # already 0–1; blank/missing → 0.0
kev_n  = 1 if on CISA KEV else 0
crit_n = asset_criticality / 5
inet_n = 1 if internet_facing else 0

priority_score = 100 * (
    0.30 * cvss_n +
    0.25 * epss_n +
    0.25 * kev_n +
    0.15 * crit_n +
    0.05 * inet_n
)
```

The result is rounded to 1 decimal and stored at import time. Sorting and filtering never recompute scores.

**Severity bands**

| Band     | Score   | Remediation window   |
|----------|---------|----------------------|
| Critical | ≥ 75    | 48 hours             |
| High     | ≥ 50    | 7 days               |
| Medium   | ≥ 25    | 30 days              |
| Low      | < 25    | next patch cycle     |

Worked example: CVSS 8.0, EPSS 0.5, on KEV, criticality 4, internet-facing:

`100 * (0.30*0.8 + 0.25*0.5 + 0.25*1 + 0.15*0.8 + 0.05*1) = 78.5` (Critical).

**Rising Risk flag** (not scored): `not on_kev` AND `epss_previous` present AND `(epss - epss_previous) >= 0.10`.

**Risk acceptance:** Critical cannot be accepted. High expires in 90 days; Medium and Low in 180 days. No auto-renewal. Expired exceptions return to the queue flagged for re-review.

## Run

Arch (and most current Linux distros) will refuse a system-wide `pip install` — that is PEP 668, not a broken repo. Use a virtualenv:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

If `.venv` already exists, skip the first line. Always run `uvicorn` from the activated venv (or call `.venv/bin/uvicorn main:app --reload`) so you do not pick up the system copy, which is missing `python-multipart`.

Do not use `pip install --break-system-packages`, and do not install the unrelated `multipart` package.

Open [http://localhost:8000](http://localhost:8000). A clone of **main** is the full app: FastAPI backend, dashboard, samples, and live enrichment. Offline mode (the default) works with no API keys.

## Live mode setup

EPSS and KEV are public and need no key. NVD requires a key, and **it must stay out of git** (assignment rule, and it would be baked into history forever). Each teammate should use their own key so you do not share one 50-request / 30-second budget:

1. Request a free key: [https://nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key)
2. In the repo root:

```bash
cp .env.example .env
```

3. Put your key in `.env` as `NVD_API_KEY=...` and keep `LIVE_MODE=1`.
4. Restart `uvicorn`.

`.env` is gitignored. If someone already has a working key, send it in chat or in person instead of in a commit, gist, or screenshot in the repo.

Live mode is **off** unless `LIVE_MODE=1`. The app reads `.env` with a tiny stdlib loader (no `python-dotenv`). `NVD_API_KEY` is sent only as the NVD `apiKey` request header. It is never returned to the browser, written to logs, or stored in git-tracked files. If the key is missing, Owlert shows `NVD API key not configured — see README` and skips live NVD lookups; EPSS and KEV still run.

## Gemini summaries and titles

AI features are optional and **additive**. The deterministic template summary remains the default and the fallback. Gemini never changes scores, ranks, severity bands, KEV status, or Rising Risk.

1. Create a free key in [Google AI Studio](https://aistudio.google.com/apikey).
2. Add it to `.env` as `GEMINI_API_KEY=...` (see `.env.example`).
3. Restart `uvicorn`.

If the key is missing, **Generate AI summary** and **Ask Owlie** are disabled with the tooltip `Gemini key not configured — see README.` Template summaries and every other feature keep working.

**Ask Owlie** is a Gemini chat on the Ask Owlie tab. Owlie can use Google Search and a live NVD “published this month” extract for current disclosures, plus a snapshot of the current queue. It never changes scores, ranks, bands, KEV, or Rising Risk. Opening greetings rotate by time of day (night watch 9pm–5am vs. session welcome).

Expand a row and click **Generate AI summary** to rewrite that one finding (not the whole queue). The model must start with the computed band (`CRITICAL:`, …); KEV findings must mention the catalog; downplaying language is rejected. Any validation miss retries once, then falls back to the template with provenance `Template (AI validation failed)`. Valid AI text is cached for 7 days per CVE+band. Use **(demo: force fallback)** to exercise that path without calling the API.

After live NVD enrichment, title-less rows are batched (up to 20 per request) for short AI titles. Invalid titles fall back to the first 80 characters of the NVD description plus an ellipsis. Provenance is `uploaded`, `AI title`, or `NVD description (truncated)`.

**Privacy:** free-tier Gemini may use prompts for training. This feature is demo-only with sample data; a production deployment would require a paid/no-training tier or a locally hosted model (e.g., Ollama), because sending a real vulnerability inventory to a free consumer AI tier would itself be a security exposure.

`GEMINI_API_KEY` is sent only as the `x-goog-api-key` header. It is never returned to the browser, written to logs, or stored in git-tracked files.

In live mode, `cvss`, `epss`, and `title` are optional on upload. Values present in the file always win unless you check **Overwrite uploaded CVSS/EPSS** (CVSS/EPSS only; KEV always comes from the loaded catalog). After import, click **Enrich from live sources**. Use **Load IDs-only sample (live demo)** (`sample_data/vulns_ids_only.csv`) to try a 12-row file that contains only required identity/asset columns.

Leave that overwrite box unchecked on the small grading sample. Those rows already have CVSS/EPSS, and the live catalog now lists every one of them as KEV with EPSS near 1.0 — preferring live values there collapses every band to Critical. The IDs-only sample is the live-pipeline demo: it mixes the required KEV trio with CVEs that are **not** on the current catalog so scores still spread.

| Source | URL | Key | Rate limit | TTL | Fallback |
|--------|-----|-----|------------|-----|----------|
| FIRST EPSS | `https://api.first.org/data/v1/epss` | No | Batch `cve=` under 2000 chars; 10s timeout | 24h (current and dated) | Uploaded `epss` / `epss_previous` |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | No | Fetch once at startup and on **Refresh KEV**; browser-like User-Agent | 24h | Live → `cache/kev_cache.json` → bundled `kev_snapshot.json` |
| NVD CVE 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Yes (`NVD_API_KEY`) | 50 req / 30s; Owlert waits ≥0.7s and never parallelizes | 7 days per CVE | Uploaded CVSS/title; skip live calls if key missing |
| Gemini Flash (`GEMINI_MODEL`) | `generativelanguage.googleapis.com` | Yes (`GEMINI_API_KEY`) | ≥4s between calls; 429 waits 10s and retries once | 7 days (summary per CVE+band) | Deterministic template summary; truncated NVD description for titles |

Optional: regenerate the ~400-row performance sample (already generated in this tree):

```bash
python sample_data/generate_sample.py
```

## Load samples

From the dashboard header:

- **Load small sample** — 15 hand-crafted rows (`sample_data/vulns_small.csv`). Log4Shell ranks #1. Includes a KEV vs non-KEV matched pair (`CVE-2021-34527` vs `CVE-2020-0796`), two blank EPSS fields, four owners, three business units, the 78.5 worked example (`CVE-2023-23397`), two Rising Risk rows, and a KEV row with a large EPSS delta that does **not** flag. `first_seen` dates are spread across several weeks so Risk Trends is a line, not a single day.
- **Load scanner-format sample** — the same 15 records with Nessus-style headers (`sample_data/vulns_nessus_style.csv`) to demonstrate alias mapping (`Plugin Publication Date` → `first_seen`).
- **Load large sample** — ~400 randomized rows (`sample_data/vulns_large.csv`) with appearance dates across about 60 days.
- **Load IDs-only sample (live demo)** — visible when `LIVE_MODE=1`. Twelve real CVE IDs with no CVSS/EPSS/title (`sample_data/vulns_ids_only.csv`); use **Enrich from live sources** to fill them. Mixes the required KEV trio with CVEs that are not on the current catalog so the list still has more than one severity band.
- Or choose any CSV/JSON file and click **Upload**. Re-uploading replaces the current dataset.

`sample_data/vulns_malformed.csv` is missing the required `cvss` column and is used to demonstrate the HTTP 400 error banner.

Scanner exports can use common aliases (`Plugin Name`, `Host`, `CVSS v3 Base Score`, `Assigned To`, `Plugin Publication Date`, …). Owlert maps them to canonical columns before validation. `first_seen` is optional; if it is missing, Owlert spreads imported rows across the last 30 days so the trend chart is not a single spike.

## Reports

**Reports** and **Risk Trends** share a Day / Week / Year window based on `first_seen` (when the finding appeared in the queue), not on the import click. **Export CSV** downloads the rows that first appeared in that window. Scores are never recomputed.

Optional live snapshots (Settings → History snapshot interval) can run every 15 minutes, hour, 6 hours, or daily while the server is up. The default is off, so it is not stuck on a 15-minute or 14-point dump.

## Testing

Each acceptance criterion maps to a reproduction step. Start the server first.

1. **Small sample populates the dashboard** — Click **Load small sample**. Banner shows imported rows; the table lists 15 vulnerabilities with Log4Shell (`CVE-2021-44228`) at rank #1. No error banner.
2. **Malformed file shows an error banner** — Choose `sample_data/vulns_malformed.csv` and click **Upload**. A red banner appears with `Missing required column: cvss`. The page does not crash or go blank.
3. **Hand-checked score 78.5** — After loading the small sample, find `CVE-2023-23397` (Outlook). The Score column shows **78.5**.
4. **Factor breakdown on expand** — Click that row (or any row). The expansion shows labeled factor rows with points (CVSS, EPSS, KEV, criticality, internet-facing).
5. **KEV member ranks above its twin** — In the small sample, `CVE-2021-34527` (PrintNightmare, KEV) ranks above `CVE-2020-0796` (same CVSS 8.8, same criticality 4, same EPSS 0.45, not on KEV).
6. **Asset Owner filter** — Set Asset Owner to `AppSec`. Only AppSec rows remain.
7. **Empty state** — Set Business Unit to `Finance` and Severity to `Low`. The table is replaced with “No vulnerabilities match the current filters” and a clear-filters link. (The small sample has no Low-severity Finance rows.)
8. **Sort does not mutate scores** — Note the Score values. Click the **CVSS** header, then click **Score** to return to priority order. Every `priority_score` is unchanged.
9. **Executive summary for a Critical KEV vuln** — Expand `CVE-2021-44228`. The summary starts with `CRITICAL:` and mentions CISA’s Known Exploited Vulnerabilities catalog.
10. **Large sample performance** — Click **Load large sample**. ~400 rows import successfully; sorting by Score/CVSS/EPSS and changing filters remains responsive.
11. **Rising Risk** — After the small sample, `CVE-2017-5638` (0.03 → 0.38) and `CVE-2015-1635` (0.05 → 0.22) show an amber **RISING** badge and appear under **Rising Risk only**. `CVE-2023-23397` has a large EPSS delta but is on KEV, so it does **not** get the badge.
12. **Scanner-format upload** — Click **Load scanner-format sample**. Import succeeds and the success banner lists mappings such as `Mapped 'Plugin Name' → title`.
13. **Accept Risk** — Expand a High-severity row (for example PrintNightmare). Submit **Accept Risk** with a name and justification. Expiry is 90 days out; the row leaves the Queue and appears under **Accepted Risk**. Expand a Critical row: Accept Risk is disabled with tooltip “Critical findings must be remediated, not accepted.”
14. **Exception expiry** — On an accepted item, click `(demo: simulate expiry)`. The finding returns to the Queue flagged “Exception expired — re-review required.”
15. **ROI card** — After upload, the triage card shows the CVSS-only count, the risk-based count, the percentage reduction, and 100% KEV retention.
16. **Risk Trends and report export** — After the small sample, the time chart shows more than one date. On **Reports**, switch Day / Week / Year and click **Export CSV**. The file lists findings that first appeared in that window.
