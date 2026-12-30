(() => {
  const MONTHS = [
    "",
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
  ];

  const TIER_LABELS = {
    1: "Tier 1 · Victim / Regulator",
    2: "Tier 2 · Security Research",
    3: "Tier 3 · News",
  };

  const state = {
    incidents: [],
    schemaVersion: "1.0",
    search: "",
    year: "",
    access: "",
    impact: "",
    service: "",
    sort: "desc",
    selectedId: null,
  };

  const els = {
    statTotal: document.getElementById("stat-total"),
    statFiltered: document.getElementById("stat-filtered"),
    statRange: document.getElementById("stat-range"),
    statSources: document.getElementById("stat-sources"),
    schemaVersion: document.getElementById("schema-version"),
    yearChart: document.getElementById("year-chart"),
    clearYearBtn: document.getElementById("clear-year-btn"),
    searchInput: document.getElementById("search-input"),
    yearFilter: document.getElementById("year-filter"),
    accessFilter: document.getElementById("access-filter"),
    impactFilter: document.getElementById("impact-filter"),
    serviceFilter: document.getElementById("service-filter"),
    sortSelect: document.getElementById("sort-select"),
    resetBtn: document.getElementById("reset-filters"),
    tbody: document.getElementById("incidents-tbody"),
    backdrop: document.getElementById("drawer-backdrop"),
    drawer: document.getElementById("detail-drawer"),
    drawerDate: document.getElementById("drawer-date"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerBody: document.getElementById("drawer-body"),
    drawerClose: document.getElementById("drawer-close"),
    copyLinkBtn: document.getElementById("copy-link-btn"),
    themeToggle: document.getElementById("theme-toggle"),
  };

  function initTheme() {
    const saved = localStorage.getItem("aws-incidents-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      document.documentElement.setAttribute("data-theme", "light");
    }
    els.themeToggle.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
      const next = cur === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("aws-incidents-theme", next);
    });
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatProse(text) {
    // Strip markdown footnote anchor markup like [<sup>2</sup>](#2) and inline code backticks
    let cleaned = String(text)
      .replace(/\[<sup>\d+<\/sup>\]\(#\d+\)/g, "")
      .replace(/\\~/g, "~")
      .replace(/\\\|/g, "|");
    // Render safe [label](https://...) links inside prose cells
    const parts = [];
    const linkRe = /\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g;
    let last = 0;
    let m;
    while ((m = linkRe.exec(cleaned)) !== null) {
      parts.push(escapeHtml(cleaned.slice(last, m.index)));
      parts.push(
        `<a href="${escapeHtml(m[2])}" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()">${escapeHtml(m[1])}</a>`
      );
      last = m.index + m[0].length;
    }
    parts.push(escapeHtml(cleaned.slice(last)));
    return parts.join("").replace(/`([^`]+)`/g, "<code>$1</code>");
  }

  function formatDate(iso) {
    if (!iso) return "";
    if (iso.length === 4) return iso;
    const [y, m] = iso.split("-");
    const monthName = MONTHS[parseInt(m, 10)] || "";
    return monthName ? `${y}, ${monthName}` : y;
  }

  function formatEnum(val) {
    return String(val)
      .replace(/_/g, " ")
      .replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function sortKey(inc) {
    const [y, m] = inc.date.split("-");
    return Number(y) * 100 + (m ? Number(m) : 0);
  }

  function trailDiscoverUrl(api) {
    // service:EventName -> https://traildiscover.cloud/
    return `https://traildiscover.cloud/#${encodeURIComponent(api.replace(":", "-"))}`;
  }

  function populateSelect(selectEl, values, formatter) {
    if (!values.length) {
      selectEl.classList.add("hidden");
      return;
    }
    selectEl.classList.remove("hidden");
    const first = selectEl.options[0];
    selectEl.innerHTML = "";
    selectEl.appendChild(first);
    values.forEach((v) => {
      const opt = document.createElement("option");
      opt.value = v;
      opt.textContent = formatter ? formatter(v) : v;
      selectEl.appendChild(opt);
    });
  }

  function buildFilterOptions() {
    const years = Array.from(new Set(state.incidents.map((i) => i.date.slice(0, 4)))).sort().reverse();
    populateSelect(els.yearFilter, years);

    const accesses = Array.from(new Set(state.incidents.flatMap((i) => i.initial_access || []))).sort();
    populateSelect(els.accessFilter, accesses, formatEnum);

    const impacts = Array.from(new Set(state.incidents.flatMap((i) => i.impact_categories || []))).sort();
    populateSelect(els.impactFilter, impacts, formatEnum);

    const services = Array.from(new Set(state.incidents.flatMap((i) => i.aws_services || []))).sort();
    populateSelect(els.serviceFilter, services, (s) => s.toUpperCase());
  }

  function getFilteredIncidents() {
    const q = state.search.trim().toLowerCase();
    const list = state.incidents.filter((inc) => {
      if (state.year && !inc.date.startsWith(state.year)) return false;
      if (state.access && !(inc.initial_access || []).includes(state.access)) return false;
      if (state.impact && !(inc.impact_categories || []).includes(state.impact)) return false;
      if (state.service && !(inc.aws_services || []).includes(state.service)) return false;
      if (!q) return true;
      const haystack = [
        inc.name,
        inc.date,
        formatDate(inc.date),
        inc.summary.root_cause,
        inc.summary.escalation,
        inc.summary.impact,
        ...(inc.initial_access || []),
        ...(inc.impact_categories || []),
        ...(inc.aws_services || []),
        ...(inc.cloudtrail_apis || []),
        ...(inc.mitre_attack || []),
        ...(inc.cves || []),
        ...(inc.actors || []),
        ...inc.sources.map((s) => `${s.title} ${s.url}`),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    if (state.sort === "desc") {
      list.sort((a, b) => sortKey(b) - sortKey(a) || b.id.localeCompare(a.id));
    } else if (state.sort === "asc") {
      list.sort((a, b) => sortKey(a) - sortKey(b) || a.id.localeCompare(b.id));
    } else {
      list.sort((a, b) => a.name.localeCompare(b.name));
    }
    return list;
  }

  function renderYearChart() {
    const counts = new Map();
    state.incidents.forEach((inc) => {
      const y = inc.date.slice(0, 4);
      counts.set(y, (counts.get(y) || 0) + 1);
    });
    const years = Array.from(counts.keys()).sort();
    const maxCount = Math.max(...counts.values(), 1);

    const width = Math.max(600, years.length * 64);
    const height = 155;
    const topPad = 24;
    const bottomPad = 28;
    const plotHeight = height - topPad - bottomPad;
    const slot = width / Math.max(years.length, 1);
    const barW = Math.min(40, slot * 0.62);

    const bars = years
      .map((yr, idx) => {
        const cnt = counts.get(yr);
        const h = Math.max(4, (cnt / maxCount) * plotHeight);
        const x = idx * slot + (slot - barW) / 2;
        const y = topPad + (plotHeight - h);
        const cx = x + barW / 2;
        const cls = state.year ? (state.year === yr ? "chart-bar active" : "chart-bar dimmed") : "chart-bar";
        return `
          <g class="chart-bar-group" data-year="${yr}" tabindex="0" role="button" aria-label="${yr}: ${cnt} incidents">
            <rect class="${cls}" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="3" />
            <text class="chart-count" x="${cx.toFixed(1)}" y="${(y - 6).toFixed(1)}">${cnt}</text>
            <text class="chart-year" x="${cx.toFixed(1)}" y="${height - 8}">${yr}</text>
          </g>
        `;
      })
      .join("");

    els.yearChart.innerHTML = `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="xMidYMid meet">${bars}</svg>`;

    els.yearChart.querySelectorAll(".chart-bar-group").forEach((g) => {
      const toggle = () => {
        const yr = g.getAttribute("data-year");
        state.year = state.year === yr ? "" : yr;
        els.yearFilter.value = state.year;
        render();
      };
      g.addEventListener("click", toggle);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
    });
  }

  function renderTable(filtered) {
    if (!filtered.length) {
      els.tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No incidents match the current filters.</td></tr>`;
      return;
    }

    els.tbody.innerHTML = filtered
      .map((inc) => {
        const escClass = inc.summary.escalation === "N/A" || inc.summary.escalation === "Unknown" ? "muted-cell" : "";
        const rootClass = inc.summary.root_cause === "Unknown" ? "muted-cell" : "";
        const sourcesHtml = inc.sources
          .map(
            (s) =>
              `<a href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()">${escapeHtml(s.title)}</a>`
          )
          .join("");
        return `
          <tr data-id="${escapeHtml(inc.id)}" tabindex="0">
            <td class="col-name">${escapeHtml(inc.name)}</td>
            <td class="col-date">${escapeHtml(formatDate(inc.date))}</td>
            <td class="col-root ${rootClass}">${formatProse(inc.summary.root_cause)}</td>
            <td class="col-esc ${escClass}">${formatProse(inc.summary.escalation)}</td>
            <td class="col-impact">${formatProse(inc.summary.impact)}</td>
            <td class="col-links"><div class="source-list">${sourcesHtml}</div></td>
          </tr>
        `;
      })
      .join("");

    els.tbody.querySelectorAll("tr[data-id]").forEach((row) => {
      const open = () => openDrawer(row.getAttribute("data-id"));
      row.addEventListener("click", open);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          open();
        }
      });
    });
  }

  function renderPills(items, { accent = false, formatter = (x) => x, linkFn = null } = {}) {
    if (!items || !items.length) return "";
    const cls = accent ? "pill pill-accent" : "pill";
    return `<div class="pill-row">${items
      .map((item) => {
        const label = escapeHtml(formatter(item));
        if (linkFn) {
          return `<a class="${cls}" href="${escapeHtml(linkFn(item))}" target="_blank" rel="noopener noreferrer">${label}</a>`;
        }
        return `<span class="${cls}">${label}</span>`;
      })
      .join("")}</div>`;
  }

  function openDrawer(id) {
    const inc = state.incidents.find((x) => x.id === id);
    if (!inc) return;
    state.selectedId = id;
    history.replaceState(null, "", `#incident=${encodeURIComponent(id)}`);

    els.drawerDate.textContent = inc.disclosed
      ? `${formatDate(inc.date)} · Disclosed ${inc.disclosed}`
      : formatDate(inc.date);
    els.drawerTitle.textContent = inc.name;

    const sections = [
      `<div class="detail-section"><h3>Root Cause</h3><p>${formatProse(inc.summary.root_cause)}</p></div>`,
      `<div class="detail-section"><h3>Escalation Vector(s)</h3><p>${formatProse(inc.summary.escalation)}</p></div>`,
      `<div class="detail-section"><h3>Impact</h3><p>${formatProse(inc.summary.impact)}</p></div>`,
    ];

    if (inc.initial_access?.length) {
      sections.push(`<div class="detail-section"><h3>Initial Access</h3>${renderPills(inc.initial_access, { accent: true, formatter: formatEnum })}</div>`);
    }
    if (inc.impact_categories?.length) {
      sections.push(`<div class="detail-section"><h3>Impact Categories</h3>${renderPills(inc.impact_categories, { formatter: formatEnum })}</div>`);
    }
    if (inc.aws_services?.length) {
      sections.push(`<div class="detail-section"><h3>AWS Services</h3>${renderPills(inc.aws_services, { formatter: (s) => s.toUpperCase() })}</div>`);
    }
    if (inc.cloudtrail_apis?.length) {
      sections.push(
        `<div class="detail-section"><h3>CloudTrail APIs (TrailDiscover)</h3>${renderPills(inc.cloudtrail_apis, {
          accent: true,
          linkFn: trailDiscoverUrl,
        })}</div>`
      );
    }
    if (inc.mitre_attack?.length) {
      sections.push(
        `<div class="detail-section"><h3>MITRE ATT&amp;CK</h3>${renderPills(inc.mitre_attack, {
          linkFn: (t) => `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`,
        })}</div>`
      );
    }
    if (inc.cves?.length) {
      sections.push(
        `<div class="detail-section"><h3>CVEs</h3>${renderPills(inc.cves, {
          linkFn: (c) => `https://nvd.nist.gov/vuln/detail/${c}`,
        })}</div>`
      );
    }

    const srcItems = inc.sources
      .map((s) => {
        const tier = s.tier ? `<span class="pill">${escapeHtml(TIER_LABELS[s.tier] || `Tier ${s.tier}`)}</span>` : "";
        const arch = s.archive_url
          ? `<a class="pill" href="${escapeHtml(s.archive_url)}" target="_blank" rel="noopener noreferrer">Archive</a>`
          : "";
        return `<li><a href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.title)}</a>${tier}${arch}</li>`;
      })
      .join("");
    sections.push(`<div class="detail-section"><h3>Sources</h3><ul class="detail-sources">${srcItems}</ul></div>`);
    sections.push(
      `<div class="detail-section"><h3>YAML Source</h3><p><a href="https://github.com/ramimac/aws-customer-security-incidents/blob/main/data/incidents/${encodeURIComponent(
        inc.id
      )}.yaml" target="_blank" rel="noopener noreferrer">data/incidents/${escapeHtml(inc.id)}.yaml</a></p></div>`
    );

    els.drawerBody.innerHTML = sections.join("");
    els.backdrop.classList.remove("hidden");
    els.drawer.classList.remove("hidden");
    els.drawerClose.focus();
  }

  function closeDrawer() {
    state.selectedId = null;
    els.backdrop.classList.add("hidden");
    els.drawer.classList.add("hidden");
    if (window.location.hash.startsWith("#incident=")) {
      history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }

  function render() {
    const filtered = getFilteredIncidents();
    els.statTotal.textContent = String(state.incidents.length);
    els.statFiltered.textContent = String(filtered.length);
    const hasFilter = Boolean(state.search || state.year || state.access || state.impact || state.service);
    els.resetBtn.classList.toggle("hidden", !hasFilter);
    els.clearYearBtn.classList.toggle("hidden", !state.year);
    renderYearChart();
    renderTable(filtered);
  }

  function bindControls() {
    els.searchInput.addEventListener("input", (e) => {
      state.search = e.target.value;
      render();
    });
    els.yearFilter.addEventListener("change", (e) => {
      state.year = e.target.value;
      render();
    });
    els.accessFilter.addEventListener("change", (e) => {
      state.access = e.target.value;
      render();
    });
    els.impactFilter.addEventListener("change", (e) => {
      state.impact = e.target.value;
      render();
    });
    els.serviceFilter.addEventListener("change", (e) => {
      state.service = e.target.value;
      render();
    });
    els.sortSelect.addEventListener("change", (e) => {
      state.sort = e.target.value;
      render();
    });
    els.clearYearBtn.addEventListener("click", () => {
      state.year = "";
      els.yearFilter.value = "";
      render();
    });
    els.resetBtn.addEventListener("click", () => {
      state.search = "";
      state.year = "";
      state.access = "";
      state.impact = "";
      state.service = "";
      els.searchInput.value = "";
      els.yearFilter.value = "";
      els.accessFilter.value = "";
      els.impactFilter.value = "";
      els.serviceFilter.value = "";
      render();
    });
    els.drawerClose.addEventListener("click", closeDrawer);
    els.backdrop.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.selectedId) closeDrawer();
    });
    els.copyLinkBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(window.location.href);
        const orig = els.copyLinkBtn.textContent;
        els.copyLinkBtn.textContent = "Copied!";
        setTimeout(() => (els.copyLinkBtn.textContent = orig), 1500);
      } catch {
        els.copyLinkBtn.textContent = "Copy failed";
      }
    });
  }

  async function boot() {
    initTheme();
    bindControls();
    try {
      const res = await fetch("data/incidents.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = await res.json();
      state.incidents = payload.incidents || [];
      state.schemaVersion = payload.schema_version || "1.0";
      els.schemaVersion.textContent = `v${state.schemaVersion}`;

      const years = state.incidents.map((i) => i.date.slice(0, 4)).sort();
      els.statRange.textContent = years.length ? `${years[0]}–${years[years.length - 1]}` : "—";
      const totalSources = state.incidents.reduce((sum, i) => sum + (i.sources?.length || 0), 0);
      els.statSources.textContent = String(totalSources);

      buildFilterOptions();
      render();

      const hash = window.location.hash;
      if (hash.startsWith("#incident=")) {
        const targetId = decodeURIComponent(hash.slice("#incident=".length));
        openDrawer(targetId);
      }
    } catch (err) {
      els.tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Failed to load incident data (${escapeHtml(err.message)}).</td></tr>`;
    }
  }

  boot();
})();
