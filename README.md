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
