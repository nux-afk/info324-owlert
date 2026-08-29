(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    sort: "priority_score",
    order: "desc",
    expandedId: null,
    hasData: false,
    owners: [],
    units: [],
    view: "queue",
    page: "dashboard",
    liveMode: false,
    geminiKeyConfigured: null,
    owlieHistory: [],
    owlieBusy: false,
    historyWindow: "week",
    trendPoints: null,
  };

  const PAGE_META = {
    dashboard: ["Dashboard", "Unified vulnerability view."],
    vulnerabilities: ["Vulnerabilities", "The dashboard queue, with room to filter and review."],
    sources: ["Sources", "Import scans and enrich from live catalogs."],
    trends: ["Risk Trends", "Findings over time by first-seen date. Red = algorithm priority, orange = KEV."],
    owlie: ["Ask Owlie", "Cybersecurity questions, grounded in the current queue."],
    alerts: ["Alerts", "Rising Risk findings that are climbing before KEV confirmation."],
    reports: ["Reports", "Export findings by the day, week, or year they first appeared."],
    settings: ["Settings", "Live mode and source configuration."],
  };

  const fileInput = $("file-input");
  const fileName = $("file-name");
  const banner = $("banner");

  fileInput.addEventListener("change", () => {
    fileName.textContent = fileInput.files[0]?.name || "Choose CSV or JSON scan file";
  });

  $("upload-btn").addEventListener("click", () => {
    if (!fileInput.files[0]) {
      showBanner("Choose a CSV or JSON file first.", "error");
      return;
    }
    uploadFile(fileInput.files[0]);
  });

  $("load-small").addEventListener("click", () => loadSample("/sample_data/vulns_small.csv", "vulns_small.csv"));
  $("dash-load-small")?.addEventListener("click", () => loadSample("/sample_data/vulns_small.csv", "vulns_small.csv"));
  $("load-scanner").addEventListener("click", () => loadSample("/sample_data/vulns_nessus_style.csv", "vulns_nessus_style.csv"));
  $("load-large").addEventListener("click", () => loadSample("/sample_data/vulns_large.csv", "vulns_large.csv"));
  $("load-ids")?.addEventListener("click", () => loadSample("/sample_data/vulns_ids_only.csv", "vulns_ids_only.csv"));
  $("dash-load-ids")?.addEventListener("click", () => loadSample("/sample_data/vulns_ids_only.csv", "vulns_ids_only.csv"));
  $("enrich-btn")?.addEventListener("click", runEnrichment);
  $("refresh-kev-btn")?.addEventListener("click", refreshKev);
  $("clear-filters").addEventListener("click", clearFilters);
  $("empty-clear").addEventListener("click", clearFilters);

  ["filter-owner", "filter-unit", "filter-severity"].forEach((id) => {
    $(id).addEventListener("change", refreshTable);
  });
  $("filter-kev").addEventListener("change", refreshTable);
  $("filter-rising").addEventListener("change", refreshTable);

  $("tab-queue").addEventListener("click", () => setView("queue"));
  $("tab-accepted").addEventListener("click", () => setView("accepted"));

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => setPage(btn.dataset.page));
  });

  $("nav-toggle")?.addEventListener("click", () => {
    const shell = document.querySelector(".shell");
    const collapsed = shell.classList.toggle("nav-collapsed");
    const btn = $("nav-toggle");
    btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    btn.setAttribute("aria-label", collapsed ? "Open navigation" : "Close navigation");
    btn.title = collapsed ? "Open navigation" : "Close navigation";
    const sidebar = document.querySelector(".sidebar");
    const onEnd = (ev) => {
      if (ev.propertyName && ev.propertyName !== "width") return;
      sidebar.removeEventListener("transitionend", onEnd);
      redrawTrends();
    };
    sidebar.addEventListener("transitionend", onEnd);
    requestAnimationFrame(() => redrawTrends());
  });

  document.querySelectorAll(".window-tab").forEach((btn) => {
    btn.addEventListener("click", () => setHistoryWindow(btn.dataset.window));
  });
  $("export-report")?.addEventListener("click", () => {
    const windowKey = state.historyWindow || "week";
    window.location.href = `/api/reports/export?window=${encodeURIComponent(windowKey)}`;
  });
  $("history-interval")?.addEventListener("change", async (ev) => {
    const minutes = Number(ev.target.value);
    await fetch("/api/settings/history", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ interval_minutes: minutes }),
    }).catch(() => null);
  });

  document.querySelectorAll("th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.dataset.sort;
      if (state.sort === key) {
        state.order = state.order === "desc" ? "asc" : "desc";
      } else {
        state.sort = key;
        state.order = "desc";
      }
      refreshTable();
    });
  });

  function setHistoryWindow(windowKey) {
    const next = windowKey === "day" || windowKey === "year" ? windowKey : "week";
    state.historyWindow = next;
    document.querySelectorAll(".window-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.window === next);
    });
    loadStats().catch(() => null);
  }

  function renderReportWindow(stats) {
    const copy = $("report-window-copy");
    if (!copy) return;
    if (!stats.total) {
      copy.textContent = "Load a sample to see findings in this window.";
      return;
    }
    const labels = {
      day: "today",
      week: "the last 7 days",
      year: "the last year",
    };
    const when = labels[stats.window] || "this window";
    copy.textContent = `${stats.window_new} finding(s) first appeared ${when}.`;
  }

  function setPage(page) {
    state.page = page;
    const meta = PAGE_META[page] || PAGE_META.dashboard;
    $("page-title").textContent = meta[0];
    $("page-sub").textContent = meta[1];
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.page === page);
    });
    document.querySelectorAll("[data-page-panel]").forEach((el) => {
      el.classList.toggle("hidden", el.getAttribute("data-page-panel") !== page);
    });
    const showMetrics = page === "dashboard" || page === "vulnerabilities" || page === "trends";
    const showTable = page === "dashboard" || page === "vulnerabilities" || page === "alerts";
    $("metrics-dock").classList.toggle("hidden", !showMetrics);
    $("table-dock").classList.toggle("hidden", !showTable);
    $("table-dock").classList.toggle("extended", page === "vulnerabilities");
    document.querySelector(".page-header").classList.toggle("owlie-hide", page === "owlie");
    document.querySelector(".app-main").classList.toggle("has-table", showTable);
    document.querySelector(".app-main").classList.toggle("owlie-mode", page === "owlie");
    if (page === "owlie") {
      refreshOwlieLanding();
      $("owlie-input")?.focus();
    }
    if (page === "alerts") {
      state.view = "queue";
      $("tab-queue").classList.add("active");
      $("tab-accepted").classList.remove("active");
    }
    refreshTable();
    if ((page === "dashboard" || page === "trends") && state.trendPoints) {
      requestAnimationFrame(() => redrawTrends());
    }
  }

  function setView(view) {
    state.view = view;
    $("tab-queue").classList.toggle("active", view === "queue");
    $("tab-accepted").classList.toggle("active", view === "accepted");
    refreshTable();
  }

  function showBanner(message, kind, reasons, mappings) {
    banner.className = `banner ${kind}`;
    banner.replaceChildren();
    const p = document.createElement("div");
    p.textContent = message;
    banner.appendChild(p);
    if (mappings && mappings.length) {
      const label = document.createElement("div");
      label.textContent = "Column mappings applied:";
      banner.appendChild(label);
      const ul = document.createElement("ul");
      mappings.forEach((item) => {
        const li = document.createElement("li");
        li.textContent = item;
        ul.appendChild(li);
      });
      banner.appendChild(ul);
    }
    if (reasons && reasons.length) {
      const ul = document.createElement("ul");
      reasons.forEach((reason) => {
        const li = document.createElement("li");
        li.textContent = reason;
        ul.appendChild(li);
      });
      banner.appendChild(ul);
    }
  }

  function errorDetail(data) {
    if (!data) return "Upload failed";
    if (typeof data.detail === "string") return data.detail;
    if (Array.isArray(data.detail)) {
      return data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
    }
    return "Upload failed";
  }

  async function uploadFile(file) {
    const body = new FormData();
    body.append("file", file);
    if ($("prefer-live") && $("prefer-live").checked) {
      body.append("prefer_live", "true");
    }
    try {
      const res = await fetch("/api/upload", { method: "POST", body });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showBanner(errorDetail(data), "error");
        return;
      }
      const kind = data.skipped ? "warn" : "ok";
      showBanner(
        `Imported ${data.imported} rows, skipped ${data.skipped}`,
        kind,
        data.skip_reasons || [],
        data.column_mappings || []
      );
      state.expandedId = null;
      state.view = "queue";
      $("tab-queue").classList.add("active");
      $("tab-accepted").classList.remove("active");
      $("filter-owner").value = "";
      $("filter-unit").value = "";
      $("filter-severity").value = "";
      $("filter-kev").checked = false;
      $("filter-rising").checked = false;
      await loadStats();
      await refreshTable();
    } catch (err) {
      showBanner(`Upload failed: ${err.message}`, "error");
    }
  }

  async function loadSample(url, name) {
    try {
      const res = await fetch(url);
      if (!res.ok) {
        showBanner(`Could not fetch ${name} (${res.status}).`, "error");
        return;
      }
      const blob = await res.blob();
      const file = new File([blob], name, { type: "text/csv" });
      await uploadFile(file);
    } catch (err) {
      showBanner(`Could not load sample: ${err.message}`, "error");
    }
  }

  function currentQuery() {
    const params = new URLSearchParams();
    const owner = $("filter-owner").value;
    const unit = $("filter-unit").value;
    const severity = $("filter-severity").value;
    const kevOnly = $("filter-kev").checked;
    const risingOnly = $("filter-rising").checked || state.page === "alerts";
    if (owner) params.set("owner", owner);
    if (unit) params.set("business_unit", unit);
    if (severity) params.set("severity", severity);
    if (kevOnly) params.set("kev_only", "true");
    if (risingOnly) params.set("rising_only", "true");
    params.set("sort", state.sort);
    params.set("order", state.order);
    return params.toString();
  }

  function fillSelect(select, values, placeholder) {
    const current = select.value;
    select.replaceChildren();
    const all = document.createElement("option");
    all.value = "";
    all.textContent = placeholder;
    select.appendChild(all);
    values.forEach((value) => {
      const opt = document.createElement("option");
      opt.value = value;
      opt.textContent = value;
      select.appendChild(opt);
    });
    if (values.includes(current)) select.value = current;
  }

  function renderSourceChips(status) {
    const mount = $("source-chips");
    if (!status || !status.live_mode) {
      mount.classList.add("hidden");
      return;
    }
    mount.classList.remove("hidden");
    const sources = status.sources || {};
    const parts = ["kev", "epss", "nvd"].map((name) => {
      const src = sources[name] || {};
      const tier = src.tier || "fallback";
      let label = `${name.toUpperCase()}: ${tier}`;
      if (name === "nvd" && src.message && src.message.indexOf("not configured") !== -1) {
        label = `NVD: ${src.message}`;
      } else if (name === "nvd" && tier === "idle") {
        label = `NVD: ${src.message || "ready"}`;
      } else if (name === "nvd" && src.failed && tier === "failed") {
        label = src.failed
          ? `NVD: ${src.failed} failed, using uploaded values`
          : `NVD: ${src.message || "failed"}`;
      } else if (name === "nvd" && src.failed && src.ok) {
        label = `NVD: ${tier} · ${src.failed} failed`;
      } else if (src.message && (tier === "fallback" || tier === "idle")) {
        label = `${name.toUpperCase()}: ${tier}`;
      }
      const span = document.createElement("span");
      span.className = `source-chip ${tier}`;
      span.textContent = label;
      return span;
    });
    mount.replaceChildren(...parts);
  }

  function updateProgress(status) {
    const wrap = $("enrich-progress");
    const bar = $("enrich-bar");
    const text = $("enrich-progress-text");
    if (!status.live_mode) {
      wrap.classList.add("hidden");
      return;
    }
    if (status.running || status.phase === "starting") {
      wrap.classList.remove("hidden");
      const total = status.nvd_total || 0;
      const done = status.nvd_done || 0;
      const pct = total ? Math.round((done / total) * 100) : (status.phase === "done" ? 100 : 15);
      bar.style.width = `${pct}%`;
      text.textContent = status.message || "";
    } else if (status.phase === "done" || status.phase === "error") {
      wrap.classList.remove("hidden");
      bar.style.width = status.phase === "done" ? "100%" : "0";
      text.textContent = status.message || "";
    }
  }

  async function loadLiveStatus() {
    try {
      const status = await fetch("/api/enrichment/status").then((r) => r.json());
      state.liveMode = !!status.live_mode;
      state.geminiKeyConfigured = !!status.gemini_key_configured;
      $("live-controls").classList.toggle("hidden", !state.liveMode);
      $("dash-load-ids")?.classList.toggle("hidden", !state.liveMode);
      if ($("setting-live")) {
        $("setting-live").textContent = status.live_mode ? "On" : "Off";
      }
      if ($("setting-nvd")) {
        $("setting-nvd").textContent = status.nvd_key_configured
          ? "Configured"
          : "Not configured";
      }
      if ($("setting-gemini")) {
        $("setting-gemini").textContent = status.gemini_key_configured
          ? "Configured"
          : "Not configured";
      }
      if ($("owlie-model") && status.gemini && status.gemini.model) {
        $("owlie-model").textContent = status.gemini.model.replace(/^models\//, "");
      }
      syncOwlieGate();
      renderSourceChips(status);
      if (status.live_mode) updateProgress(status);
      return status;
    } catch {
      $("live-controls").classList.add("hidden");
      syncOwlieGate();
      return null;
    }
  }

  async function runEnrichment() {
    const prefer = $("prefer-live") && $("prefer-live").checked ? "true" : "false";
    const res = await fetch(`/api/enrichment/run?prefer_live=${prefer}`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showBanner(errorDetail(data), "error");
      return;
    }
    $("enrich-progress").classList.remove("hidden");
    const rid = data.run_id;
    const tick = async () => {
      const status = await loadLiveStatus();
      if (!status) return false;
      if (status.run_id === rid && !status.running && (status.phase === "done" || status.phase === "error")) {
        if (status.phase === "error") {
          showBanner(status.message || "Enrichment failed", "error");
        } else {
          showBanner(status.message || "Enrichment complete", "ok");
        }
        await loadStats();
        await refreshTable();
        return true;
      }
      return false;
    };
    if (await tick()) return;
    const poll = setInterval(async () => {
      if (await tick()) clearInterval(poll);
    }, 400);
  }

  async function refreshKev() {
    const res = await fetch("/api/enrichment/refresh-kev", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showBanner(errorDetail(data), "error");
      return;
    }
    showBanner(`KEV catalog refreshed (${data.tier}, ${data.count} IDs)`, "ok");
    await loadLiveStatus();
    await loadStats();
    await refreshTable();
  }

  function renderRoi(stats) {
    const card = $("roi-card");
    const roi = stats.roi;
    if (!stats.total || !roi) {
      card.classList.add("hidden");
      return;
    }
    const from = roi.cvss_only_queue;
    const to = roi.risk_queue;
    const pct = roi.reduction_pct;
    const sign = pct >= 0 ? "−" : "+";
    const absPct = Math.abs(pct);
    $("roi-text").textContent =
      `Triage queue: ${from} → ${to} (${sign}${absPct}%) vs CVSS-only severity triage — with ${roi.kev_retention}% of known-exploited (KEV) vulnerabilities retained.`;
    card.classList.remove("hidden");
    if ($("roi-text-reports")) {
      $("roi-text-reports").textContent = $("roi-text").textContent;
    }
  }

  async function loadStats() {
    const res = await fetch(`/api/stats?window=${encodeURIComponent(state.historyWindow || "week")}`);
    const stats = await res.json();
    $("stat-total").textContent = stats.total;
    const critical = stats.counts_by_severity.Critical || 0;
    const high = stats.counts_by_severity.High || 0;
    const prioritized = critical + high;
    $("stat-prioritized").textContent = prioritized;
    $("stat-critical").textContent = critical;
    $("stat-high").textContent = high;
    $("stat-kev").textContent = stats.kev_count;
    $("stat-rising").textContent = stats.rising_risk_count || 0;
    $("stat-exceptions").textContent = stats.active_exceptions || 0;
    if ($("stat-avg-score")) {
      $("stat-avg-score").textContent = Number(stats.avg_score || 0).toFixed(1);
    }
    setRing("ring-total", stats.total ? 1 : 0, 48);
    const tot = stats.total || 0;
    setRing("ring-prioritized", tot ? prioritized / tot : 0, 48);
    setRing("ring-kev", tot ? (stats.kev_count || 0) / tot : 0, 48);
    setRing("ring-risk", Number(stats.avg_score || 0) / 100, 46);
    state.hasData = stats.total > 0;
    state.owners = stats.owners || [];
    state.units = stats.business_units || [];
    fillSelect($("filter-owner"), state.owners, "All owners");
    fillSelect($("filter-unit"), state.units, "All units");
    renderChart(stats);
    renderRoi(stats);
    renderTrend(stats);
    renderReportWindow(stats);
    if ($("history-interval") && stats.history_interval_minutes != null) {
      $("history-interval").value = String(stats.history_interval_minutes);
    }
    await loadLiveStatus();
  }

  function setRing(id, pct, radius) {
    const el = $(id);
    if (!el) return;
    const c = 2 * Math.PI * radius;
    const clamped = Math.max(0, Math.min(1, pct));
    el.style.strokeDasharray = String(c);
    el.style.strokeDashoffset = String(c * (1 - clamped));
  }

  function renderChart(stats) {
    const legend = $("donut-legend");
    const mount = $("donut-mount");
    if (!legend || !mount) return;
    const total = stats.total || 0;
    const bands = [
      ["Critical", "≥ 75"],
      ["High", "50–74"],
      ["Medium", "25–49"],
      ["Low", "< 25"],
    ];
    const counts = bands.map(([band]) => (stats.counts_by_severity && stats.counts_by_severity[band]) || 0);
    legend.replaceChildren();
    bands.forEach(([band, range], i) => {
      const count = counts[i];
      const pct = total ? Math.round((count / total) * 100) : 0;
      const row = document.createElement("div");
      row.className = "legend-row";
      row.innerHTML = `
        <span class="legend-dot ${band}"></span>
        <span>${band} (${range})</span>
        <span class="legend-count">${count}</span>
        <span class="legend-pct">${pct}%</span>
      `;
      legend.appendChild(row);
    });

    const colors = { Critical: "#e85d5d", High: "#f0a05a", Medium: "#e8c84a", Low: "#3ddc97" };
    const cx = 90;
    const cy = 90;
    const r = 62;
    const c = 2 * Math.PI * r;
    let offset = 0;
    const arcs = bands.map(([band], i) => {
      const frac = total ? counts[i] / total : 0;
      const dash = frac * c;
      const gap = c - dash;
      const circle = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${colors[band]}" stroke-width="18" stroke-dasharray="${dash} ${gap}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})" />`;
      offset += dash;
      return circle;
    }).join("");
    mount.innerHTML = `
      <svg viewBox="0 0 180 180" role="img" aria-label="Severity distribution">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#1e2330" stroke-width="18" />
        ${arcs}
        <text x="${cx}" y="${cy - 6}" text-anchor="middle" fill="#f4f6fb" font-size="22" font-weight="700">${total.toLocaleString()}</text>
        <text x="${cx}" y="${cy + 16}" text-anchor="middle" fill="#8b93a7" font-size="12">Total</text>
      </svg>
    `;
  }

  function renderTrend(stats) {
    const points = (stats.history && stats.history.length)
      ? stats.history
      : [{ captured_at: new Date().toISOString(), total: stats.total || 0, high_priority: (stats.counts_by_severity.Critical || 0) + (stats.counts_by_severity.High || 0), kev_count: stats.kev_count || 0 }];
    state.trendPoints = points;
    redrawTrends();
  }

  function redrawTrends() {
    if (!state.trendPoints) return;
    ["trend-chart", "trend-chart-lg"].forEach((id) => drawTrend($(id), state.trendPoints));
  }

  function formatTrendDate(value) {
    const text = String(value || "");
    const match = text.match(/^(\d{4})-(\d{2})-(\d{2})/);
    const date = match
      ? new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
      : new Date(text);
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }

  function drawTrend(mount, points) {
    if (!mount) return;
    const isTall = mount.classList.contains("tall");
    const measured = Math.round(mount.clientWidth || mount.parentElement?.clientWidth || 0);
    const w = Math.max(isTall ? 960 : 640, measured || (isTall ? 1100 : 720));
    const boxH = mount.clientHeight || (isTall ? 480 : 220);
    const h = Math.max(160, boxH - 28);
    const pad = { l: 44, r: 18, t: 16, b: 30 };
    const maxY = Math.max(5, ...points.map((p) => p.total || 0));
    const niceMax = Math.ceil(maxY / 5) * 5 || 5;
    const innerW = w - pad.l - pad.r;
    const innerH = h - pad.t - pad.b;
    const xAt = (i) => pad.l + (points.length <= 1 ? innerW / 2 : (i / (points.length - 1)) * innerW);
    const yAt = (v) => pad.t + innerH - (v / niceMax) * innerH;
    const series = [
      { key: "total", color: "#7b6cf6", label: "Total" },
      { key: "high_priority", color: "#e85d5d", label: "Prioritized (algorithm)" },
      { key: "kev_count", color: "#f0a05a", label: "KEV" },
    ];
    const polylines = series.map((s) => {
      const d = points.map((p, i) => `${xAt(i)},${yAt(p[s.key] || 0)}`).join(" ");
      return `<polyline fill="none" stroke="${s.color}" stroke-width="2.5" points="${d}" />`;
    }).join("");
    const dots = series.map((s) => points.map((p, i) =>
      `<circle cx="${xAt(i)}" cy="${yAt(p[s.key] || 0)}" r="3.2" fill="${s.color}" />`
    ).join("")).join("");
    const yTicks = [0, niceMax / 2, niceMax].map((v) => {
      const y = yAt(v);
      const label = v >= 1000 ? `${(v / 1000).toFixed(v % 1000 === 0 ? 0 : 1)}K` : String(Math.round(v));
      return `<line x1="${pad.l}" y1="${y}" x2="${w - pad.r}" y2="${y}" stroke="#232836" /><text x="8" y="${y + 4}" fill="#8b93a7" font-size="11">${label}</text>`;
    }).join("");
    const xLabels = points.map((p, i) => {
      if (points.length > 8 && i !== 0 && i !== points.length - 1 && i % 2) return "";
      const label = formatTrendDate(p.captured_at);
      return `<text x="${xAt(i)}" y="${h - 8}" text-anchor="middle" fill="#8b93a7" font-size="11">${label}</text>`;
    }).join("");
    const legend = series.map((s) =>
      `<span><i class="swatch" style="background:${s.color}"></i>${s.label}</span>`
    ).join("");
    mount.innerHTML = `<div class="trend-legend">${legend}</div>
      <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Vulnerabilities over time">
        ${yTicks}${polylines}${dots}${xLabels}
      </svg>`;
  }

  function clearFilters() {
    $("filter-owner").value = "";
    $("filter-unit").value = "";
    $("filter-severity").value = "";
    $("filter-kev").checked = false;
    $("filter-rising").checked = false;
    refreshTable();
  }

  function formatEpss(epss) {
    const pct = Number(epss) * 100;
    if (Math.abs(pct - Math.round(pct)) < 1e-9) return `${Math.round(pct)}%`;
    return `${pct.toFixed(1)}%`;
  }

  function updateSortHeaders() {
    document.querySelectorAll("th.sortable").forEach((th) => {
      th.classList.remove("sorted-asc", "sorted-desc");
      if (th.dataset.sort === state.sort) {
        th.classList.add(state.order === "asc" ? "sorted-asc" : "sorted-desc");
      }
    });
  }

  function flagCell(row) {
    const parts = [];
    if (row.on_kev) parts.push('<span class="kev-badge">KEV</span>');
    if (row.rising_risk) {
      const title = escapeHtml(row.rising_message || "Rising before KEV confirmation");
      parts.push(`<span class="rising-badge" title="${title}">RISING</span>`);
    }
    return parts.join(" ") || "—";
  }

  async function refreshTable() {
    updateSortHeaders();
    const table = $("vuln-table");
    const acceptedTable = $("accepted-table");
    const body = $("vuln-body");
    const empty = $("empty-state");
    const fresh = $("fresh-state");
    body.replaceChildren();
    $("accepted-body").replaceChildren();

    if (!state.hasData) {
      table.classList.add("hidden");
      acceptedTable.classList.add("hidden");
      empty.classList.add("hidden");
      fresh.classList.remove("hidden");
      return;
    }
    fresh.classList.add("hidden");

    if (state.view === "accepted") {
      table.classList.add("hidden");
      const res = await fetch("/api/exceptions");
      const all = await res.json();
      const rows = all.filter((e) => e.status === "active");
      $("empty-message").textContent = "No active risk exceptions.";
      $("empty-clear").classList.add("hidden");
      if (!rows.length) {
        acceptedTable.classList.add("hidden");
        empty.classList.remove("hidden");
        return;
      }
      empty.classList.add("hidden");
      acceptedTable.classList.remove("hidden");
      renderAccepted(rows);
      return;
    }

    acceptedTable.classList.add("hidden");
    $("empty-message").textContent = "No vulnerabilities match the current filters.";
    $("empty-clear").classList.remove("hidden");
    const res = await fetch(`/api/vulnerabilities?${currentQuery()}`);
    const rows = await res.json();
    if (!rows.length) {
      table.classList.add("hidden");
      empty.classList.remove("hidden");
      return;
    }

    empty.classList.add("hidden");
    table.classList.remove("hidden");

    rows.forEach((row, idx) => {
      const tr = document.createElement("tr");
      tr.className = "main-row";
      tr.dataset.id = String(row.id);
      if (state.expandedId === row.id) tr.classList.add("open");
      const expired = row.exception_expired
        ? `<div class="expired-flag">Exception expired — re-review required.</div>`
        : "";
      tr.innerHTML = `
        <td>${idx + 1}</td>
        <td class="cve">${escapeHtml(row.cve_id)}</td>
        <td class="title-cell"><span class="title-clamp" title="${escapeHtml(row.title)}">${escapeHtml(row.title)}</span>${expired}</td>
        <td><span class="chip ${escapeHtml(row.severity)}">${escapeHtml(row.severity)}</span></td>
        <td class="score">${Number(row.priority_score).toFixed(1)}</td>
        <td>${Number(row.cvss).toFixed(1)}</td>
        <td>${formatEpss(row.epss)}</td>
        <td>${flagCell(row)}</td>
        <td>${escapeHtml(row.asset_name)}</td>
        <td>${escapeHtml(row.asset_owner)}</td>
        <td>${escapeHtml(row.business_unit)}</td>
      `;
      tr.addEventListener("click", () => toggleExpand(row.id));
      body.appendChild(tr);

      if (state.expandedId === row.id) {
        const detail = document.createElement("tr");
        detail.className = "detail";
        detail.dataset.for = String(row.id);
        detail.innerHTML = `<td colspan="11"><div class="detail-inner" id="detail-${row.id}">Loading…</div></td>`;
        body.appendChild(detail);
        fillDetail(row.id);
      }
    });
  }

  function renderAccepted(rows) {
    const body = $("accepted-body");
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="cve">${escapeHtml(row.cve_id)}</td>
        <td class="title-cell"><span class="title-clamp" title="${escapeHtml(row.title)}">${escapeHtml(row.title)}</span></td>
        <td><span class="chip ${escapeHtml(row.severity)}">${escapeHtml(row.severity)}</span></td>
        <td>${escapeHtml(row.accepted_by)}</td>
        <td>${escapeHtml(row.justification)}</td>
        <td>${row.days_remaining}</td>
        <td>
          <button type="button" class="btn revoke-btn" data-id="${row.vuln_id}">Revoke</button>
          <button type="button" class="linkish demo-link" data-expire="${row.vuln_id}">(demo: simulate expiry)</button>
        </td>
      `;
      body.appendChild(tr);
    });
    body.querySelectorAll(".revoke-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await fetch(`/api/vulnerabilities/${btn.dataset.id}/accept`, { method: "DELETE" });
        await loadStats();
        await refreshTable();
      });
    });
    body.querySelectorAll("[data-expire]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await fetch(`/api/vulnerabilities/${btn.dataset.expire}/simulate-expiry`, { method: "POST" });
        state.view = "queue";
        $("tab-queue").classList.add("active");
        $("tab-accepted").classList.remove("active");
        await loadStats();
        await refreshTable();
      });
    });
  }

  async function toggleExpand(id) {
    const body = $("vuln-body");
    const clicked = body?.querySelector(`tr.main-row[data-id="${id}"]`);
    if (!body || !clicked) return;

    const closeId = (vid) => {
      const row = body.querySelector(`tr.main-row[data-id="${vid}"]`);
      const detail = body.querySelector(`tr.detail[data-for="${vid}"]`);
      row?.classList.remove("open");
      detail?.remove();
    };

    if (state.expandedId === id) {
      state.expandedId = null;
      closeId(id);
      return;
    }

    if (state.expandedId != null) closeId(state.expandedId);
    state.expandedId = id;
    clicked.classList.add("open");
    const detail = document.createElement("tr");
    detail.className = "detail";
    detail.dataset.for = String(id);
    detail.innerHTML = `<td colspan="11"><div class="detail-inner" id="detail-${id}">Loading…</div></td>`;
    clicked.after(detail);
    await fillDetail(id);
  }

  async function fillDetail(id) {
    const mount = document.getElementById(`detail-${id}`);
    if (!mount) return;
    try {
      const [detailRes, summaryRes] = await Promise.all([
        fetch(`/api/vulnerabilities/${id}`),
        fetch(`/api/vulnerabilities/${id}/summary`),
      ]);
      const detail = await detailRes.json();
      const summaryData = await summaryRes.json();
      const summary = summaryData.summary || "";
      const summaryProv = summaryData.provenance || "Template";
      const geminiReady = state.geminiKeyConfigured === true;
      const geminiTitle = geminiReady
        ? "Generate an AI rewrite of this summary"
        : "Gemini key not configured — see README.";
      const maxPoints = 30;
      const factorsHtml = (detail.factors || [])
        .map((f) => {
          const width = Math.min(100, (Number(f.points) / maxPoints) * 100);
          return `
            <div class="factor">
              <span>${escapeHtml(f.label)}</span>
              <strong>${Number(f.points).toFixed(1)} pts</strong>
              <div class="factor-bar"><div class="factor-fill" style="width:${width}%"></div></div>
            </div>
          `;
        })
        .join("");
      const risingHtml = detail.rising_risk
        ? `<p class="early-warning">Early warning: exploitation probability is climbing ahead of official KEV confirmation.</p>
           <p class="delta-note">${escapeHtml(detail.rising_message || "")}</p>`
        : "";
      const prov = detail.provenance || {};
      const provKeys = state.liveMode
        ? ["title", "cvss", "epss", "epss_previous", "on_kev"]
        : (prov.title ? ["title"] : []);
      const provHtml = provKeys.filter((k) => prov[k]).length
        ? `<div class="prov-badges">${
            [
              ["title", "Title"],
              ["cvss", "CVSS"],
              ["epss", "EPSS"],
              ["epss_previous", "EPSS prior"],
              ["on_kev", "KEV"],
            ]
              .filter(([key]) => provKeys.includes(key) && prov[key])
              .map(([key, label]) => `<span class="prov-badge">${label}: ${escapeHtml(prov[key])}</span>`)
              .join("")
          }</div>`
        : "";
      const acceptDisabled = detail.severity === "Critical" || !detail.can_accept;
      const acceptTitle = detail.severity === "Critical"
        ? "Critical findings must be remediated, not accepted."
        : "";
      mount.innerHTML = `
        <div>
          <h3>${escapeHtml(detail.cve_id)}</h3>
          <p class="detail-title">${escapeHtml(detail.title || "")}</p>
          ${detail.first_seen ? `<p class="muted-copy">First appeared ${escapeHtml(detail.first_seen)}</p>` : ""}
          <h3>Score breakdown</h3>
          ${factorsHtml}
          ${risingHtml}
          ${provHtml}
        </div>
        <div>
          <div class="summary-head">
            <h3>Executive summary</h3>
            <span class="prov-badge" id="summary-prov">${escapeHtml(summaryProv)}</span>
          </div>
          <div class="summary-box" id="summary-text">${escapeHtml(summary)}</div>
          <p class="ai-caption hidden" id="ai-caption">AI-generated; severity validated against the computed score.</p>
          <div class="summary-actions">
            <button type="button" class="btn primary" id="ai-summary-btn" ${geminiReady ? "" : "disabled"} title="${escapeHtml(geminiTitle)}">Generate AI summary</button>
            <button type="button" class="linkish demo-link" id="ai-fallback-demo">(demo: force fallback)</button>
            <button type="button" class="btn" id="copy-summary">Copy</button>
            <button type="button" class="btn" id="accept-toggle" ${acceptDisabled ? "disabled" : ""} title="${escapeHtml(acceptTitle)}">Accept Risk</button>
          </div>
          <form id="accept-form" class="accept-box hidden">
            <label>Accepted by
              <input id="accept-by" name="accepted_by" required />
            </label>
            <label>Justification
              <textarea id="accept-why" name="justification" rows="3" required></textarea>
            </label>
            <button type="submit" class="btn primary">Submit exception</button>
          </form>
        </div>
      `;
      mount.addEventListener("click", (ev) => ev.stopPropagation());
      const summaryBox = mount.querySelector("#summary-text");
      const summaryProvEl = mount.querySelector("#summary-prov");
      const aiCaption = mount.querySelector("#ai-caption");
      const applySummary = (text, provenance) => {
        summaryBox.textContent = text;
        summaryProvEl.textContent = provenance;
        aiCaption.classList.toggle("hidden", provenance !== "AI (Gemini)");
      };
      mount.querySelector("#copy-summary").addEventListener("click", async (ev) => {
        ev.stopPropagation();
        try {
          await navigator.clipboard.writeText(summaryBox.textContent || "");
          ev.target.textContent = "Copied";
          setTimeout(() => { ev.target.textContent = "Copy"; }, 1200);
        } catch {
          ev.target.textContent = "Copy failed";
        }
      });
      const requestAi = async (forceFallback) => {
        const btn = mount.querySelector("#ai-summary-btn");
        const prev = btn.textContent;
        btn.disabled = true;
        btn.textContent = forceFallback ? "Forcing fallback…" : "Generating…";
        try {
          const q = forceFallback ? "?force_fallback=true" : "";
          const res = await fetch(`/api/vulnerabilities/${id}/summary/ai${q}`, { method: "POST" });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            showBanner(errorDetail(data), "error");
            return;
          }
          applySummary(data.summary || "", data.provenance || "Template");
        } catch (err) {
          applySummary(summary, "Template (AI validation failed)");
        } finally {
          btn.textContent = prev;
          if (geminiReady) btn.disabled = false;
        }
      };
      mount.querySelector("#ai-summary-btn").addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (mount.querySelector("#ai-summary-btn").disabled) return;
        requestAi(false);
      });
      mount.querySelector("#ai-fallback-demo").addEventListener("click", (ev) => {
        ev.stopPropagation();
        requestAi(true);
      });
      const toggle = mount.querySelector("#accept-toggle");
      const form = mount.querySelector("#accept-form");
      toggle.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (toggle.disabled) return;
        form.classList.toggle("hidden");
      });
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        const res = await fetch(`/api/vulnerabilities/${id}/accept`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            accepted_by: $("accept-by").value,
            justification: $("accept-why").value,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showBanner(errorDetail(data), "error");
          return;
        }
        state.expandedId = null;
        state.view = "accepted";
        $("tab-queue").classList.remove("active");
        $("tab-accepted").classList.add("active");
        await loadStats();
        await refreshTable();
      });
    } catch (err) {
      mount.textContent = `Could not load details: ${err.message}`;
    }
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  const OWLIE_NIGHT = [
    "On Night Watch?",
    "Burning the midnight logs?",
    "Who-oo’s working late?",
    "Perched for the night shift?",
    "Screeching midnight oil?",
  ];
  const OWLIE_SESSION = [
    "Who goes there?",
    "Who-oo’s logged in?",
    "Wise eyes on the wire.",
    "Feathers scanned.",
    "Welcome to the Parliament.",
  ];

  function pickOwlieGreeting() {
    const hour = new Date().getHours();
    const pool = (hour >= 21 || hour < 5) ? OWLIE_NIGHT : OWLIE_SESSION;
    return pool[Math.floor(Math.random() * pool.length)];
  }

  function owlieAvatarHtml(thinking) {
    const cls = thinking ? "owlie-avatar thinking" : "owlie-avatar";
    return `<span class="${cls}" aria-hidden="true">
      <svg viewBox="0 0 64 64">
        <path d="M18 14 L12 4 L22 10 Z" fill="#7b6cf6"/>
        <path d="M46 14 L52 4 L42 10 Z" fill="#7b6cf6"/>
        <ellipse cx="32" cy="36" rx="22" ry="20" fill="#1a1e28" stroke="#7b6cf6" stroke-width="2.4"/>
        <circle cx="24" cy="34" r="8.5" fill="#f4f6fb"/>
        <circle cx="40" cy="34" r="8.5" fill="#f4f6fb"/>
        <circle class="owlie-pupil" cx="24" cy="34" r="3.6" fill="#12151c"/>
        <circle class="owlie-pupil" cx="40" cy="34" r="3.6" fill="#12151c"/>
        <path d="M32 40 L36 46 L28 46 Z" fill="#7b6cf6"/>
      </svg>
    </span>`;
  }

  function owlieInlineFormat(text) {
    return text
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\b(CVE-\d{4}-\d{4,})\b/gi, '<span class="owlie-cve">$1</span>');
  }

  function loosenOwlieWall(text) {
    let raw = String(text || "").trim();
    if (!raw) return raw;
    if (raw.split("\n").length >= 4) return raw;
    raw = raw.replace(/\s+Next in line:\s+/i, "\n\n");
    raw = raw.replace(/\s+(CVE-\d{4}-\d{4,})/g, "\n\n**$1**\n");
    raw = raw.replace(/\s+published=(\S+)/g, "\nPublished $1");
    raw = raw.replace(/\s+CVSS=(\S+)/g, " · CVSS $1");
    return raw;
  }

  function renderOwlieText(text) {
    const escaped = escapeHtml(loosenOwlieWall(text)).trim();
    if (!escaped) return "<p></p>";
    const blocks = escaped.split(/\n{2,}/);
    return blocks.map((block) => {
      const lines = block.split("\n");
      const bullets = lines.filter((line) => /^\s*[-•]\s+/.test(line));
      const plain = lines.filter((line) => line.trim() && !/^\s*[-•]\s+/.test(line));
      if (bullets.length && bullets.length >= plain.length) {
        const items = bullets
          .map((line) => `<li>${owlieInlineFormat(line.replace(/^\s*[-•]\s+/, ""))}</li>`)
          .join("");
        const lead = plain.length
          ? `<p>${owlieInlineFormat(plain.join("<br>"))}</p>`
          : "";
        return `${lead}<ul>${items}</ul>`;
      }
      return `<p>${owlieInlineFormat(lines.join("<br>"))}</p>`;
    }).join("");
  }

  function renderOwlieItems(items) {
    const cards = (items || []).map((item) => {
      const cvss = item.cvss == null || item.cvss === "" ? "" : ` · CVSS ${escapeHtml(String(item.cvss))}`;
      const published = item.published ? `Published ${escapeHtml(String(item.published))}` : "";
      return `<article class="owlie-card">
        <header>
          <span class="owlie-cve">${escapeHtml(item.cve_id || "")}</span>
          <span class="owlie-meta">${published}${cvss}</span>
        </header>
        <p>${escapeHtml(item.summary || "")}</p>
      </article>`;
    }).join("");
    return `<p>From live NVD (not the Owlert queue). Newest publications this month:</p>
      ${cards}
      <p>Say the word if you want Owlie to compare that to the scan queue.</p>`;
  }

  function syncOwlieGate() {
    const input = $("owlie-input");
    const send = $("owlie-send");
    const gate = $("owlie-gate");
    if (!input || !send) return;
    const knownOff = state.geminiKeyConfigured === false;
    input.disabled = false;
    input.readOnly = false;
    send.disabled = !!state.owlieBusy;
    input.title = knownOff ? "Gemini key not configured — see README." : "";
    send.title = state.owlieBusy
      ? "Owlie is thinking…"
      : (knownOff ? "Gemini key not configured — see README." : "Ask Owlie");
    if (gate) gate.classList.toggle("hidden", !knownOff);
  }

  function refreshOwlieLanding() {
    syncOwlieGate();
    const chatting = state.owlieHistory.length > 0 || state.owlieBusy;
    $("owlie-hero").classList.toggle("hidden", chatting);
    $("owlie-messages").classList.toggle("hidden", !chatting);
    $("owlie-reset").classList.toggle("hidden", !chatting);
    $("panel-owlie").classList.toggle("chatting", chatting);
    if (!chatting) {
      $("owlie-greeting").textContent = pickOwlieGreeting();
    }
  }

  function appendOwlieMessage(role, text, items) {
    const mount = $("owlie-messages");
    const row = document.createElement("div");
    row.className = `owlie-bubble ${role}`;
    if (role === "owlie") {
      const body = document.createElement("div");
      body.className = "owlie-body";
      body.innerHTML = (items && items.length)
        ? renderOwlieItems(items)
        : renderOwlieText(text);
      row.innerHTML = owlieAvatarHtml(false);
      row.appendChild(body);
    } else {
      const body = document.createElement("div");
      body.className = "owlie-body";
      body.textContent = text;
      row.appendChild(body);
    }
    mount.appendChild(row);
    mount.scrollTop = mount.scrollHeight;
  }

  async function fetchOwlieAsk(text, history) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 45000);
    try {
      const res = await fetch("/api/owlie/ask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text, history }),
        signal: ctrl.signal,
      });
      return await res.json().catch(() => ({}));
    } finally {
      clearTimeout(timer);
    }
  }

  async function askOwlie(text) {
    if (state.owlieBusy) return;
    state.owlieBusy = true;
    state.owlieHistory.push({ role: "user", text });
    refreshOwlieLanding();
    appendOwlieMessage("user", text);
    $("owlie-input")?.focus();
    const pending = document.createElement("div");
    pending.className = "owlie-bubble owlie pending";
    pending.innerHTML = `${owlieAvatarHtml(true)}<div class="owlie-body"><p>Owlie is thinking<span class="owlie-ellipsis" aria-hidden="true"><i></i><i></i><i></i></span></p></div>`;
    $("owlie-messages").appendChild(pending);
    $("owlie-messages").scrollTop = $("owlie-messages").scrollHeight;
    try {
      const data = await fetchOwlieAsk(text, state.owlieHistory.slice(0, -1));
      const reply = data.reply || "Owlie ruffled a feather — try again.";
      state.owlieHistory.push({ role: "owlie", text: reply });
      pending.remove();
      appendOwlieMessage("owlie", reply, data.items);
    } catch (err) {
      pending.remove();
      const timedOut = err && (err.name === "AbortError" || err.message === "The user aborted a request.");
      const fallback = timedOut
        ? "Owlie took too long on that perch. Try a shorter question, or wait a few seconds and ask again."
        : "Owlie ruffled a feather — try again in a few seconds.";
      state.owlieHistory.push({ role: "owlie", text: fallback });
      appendOwlieMessage("owlie", fallback);
    } finally {
      state.owlieBusy = false;
      syncOwlieGate();
      $("owlie-messages").scrollTop = $("owlie-messages").scrollHeight;
      $("owlie-input")?.focus();
    }
  }

  $("owlie-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const input = $("owlie-input");
    const text = (input.value || "").trim();
    if (!text || state.owlieBusy) return;
    input.value = "";
    askOwlie(text);
  });
  $("owlie-input")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      $("owlie-form").requestSubmit();
    }
  });
  $("owlie-reset")?.addEventListener("click", () => {
    if (state.owlieBusy) return;
    state.owlieHistory = [];
    $("owlie-messages").replaceChildren();
    refreshOwlieLanding();
    $("owlie-input")?.focus();
  });

  let trendResizeTimer = 0;
  window.addEventListener("resize", () => {
    window.clearTimeout(trendResizeTimer);
    trendResizeTimer = window.setTimeout(redrawTrends, 120);
  });

  loadStats().then(refreshTable).catch((err) => {
    showBanner(`Could not load dashboard: ${err.message}`, "error");
  });
})();
