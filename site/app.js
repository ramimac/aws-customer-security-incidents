(() => {
  const MONTHS = [
    "", "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
  ];

  const state = {
    incidents: [],
    traildiscoverUrls: {},
    search: "",
    year: "",
    access: "",
    impact: "",
    service: "",
    api: "",
    ai: "",
    sort: "desc",
  };

  const els = {
    statTotal: document.getElementById("stat-total"),
    statFiltered: document.getElementById("stat-filtered"),
    statRange: document.getElementById("stat-range"),
    statSources: document.getElementById("stat-sources"),
    schemaVersion: document.getElementById("schema-version"),
    yearCounts: document.getElementById("year-counts"),
    searchInput: document.getElementById("search-input"),
    yearFilter: document.getElementById("year-filter"),
    accessFilter: document.getElementById("access-filter"),
    impactFilter: document.getElementById("impact-filter"),
    serviceFilter: document.getElementById("service-filter"),
    apiFilter: document.getElementById("api-filter"),
    aiFilter: document.getElementById("ai-filter"),
    sortSelect: document.getElementById("sort-select"),
    resetBtn: document.getElementById("reset-filters"),
    tbody: document.getElementById("incidents-tbody"),
    dialog: document.getElementById("detail-dialog"),
    dialogTitle: document.getElementById("dialog-title"),
    dialogDate: document.getElementById("dialog-date"),
    dialogBody: document.getElementById("dialog-body"),
    dialogClose: document.getElementById("dialog-close"),
    copyLinkBtn: document.getElementById("copy-link-btn"),
  };

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatProse(text) {
    const cleaned = String(text)
      .replace(/\[<sup>\d+<\/sup>\]\(#\d+\)/g, "")
      .replace(/\\~/g, "~")
      .replace(/\\\|/g, "|");
    const parts = [];
    const linkRe = /\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g;
    let last = 0;
    let m;
    while ((m = linkRe.exec(cleaned)) !== null) {
      parts.push(escapeHtml(cleaned.slice(last, m.index)));
      parts.push(`<a href="${escapeHtml(m[2])}" target="_blank" rel="noopener noreferrer">${escapeHtml(m[1])}</a>`);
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

  function sortKey(inc) {
    const [y, m] = inc.date.split("-");
    return Number(y) * 100 + (m ? Number(m) : 0);
  }

  function populateSelect(selectEl, values) {
    selectEl.hidden = values.length === 0;
    if (!values.length) return;
    const first = selectEl.options[0];
    selectEl.innerHTML = "";
    selectEl.appendChild(first);
    values.forEach((v) => {
      const opt = document.createElement("option");
      opt.value = v;
      opt.textContent = v;
      selectEl.appendChild(opt);
    });
  }

  function buildFilterOptions() {
    const years = Array.from(new Set(state.incidents.map((i) => i.date.slice(0, 4)))).sort().reverse();
    populateSelect(els.yearFilter, years);
    populateSelect(els.accessFilter, Array.from(new Set(state.incidents.flatMap((i) => i.initial_access || []))).sort());
    populateSelect(els.impactFilter, Array.from(new Set(state.incidents.flatMap((i) => i.impact_categories || []))).sort());
    populateSelect(els.serviceFilter, Array.from(new Set(state.incidents.flatMap((i) => i.aws_services || []))).sort());
    populateSelect(els.apiFilter, Array.from(new Set(state.incidents.flatMap((i) => i.cloudtrail_apis || []))).sort());
    els.aiFilter.hidden = !state.incidents.some((i) => i.ai_assisted === true);
  }

  function getFilteredIncidents() {
    const q = state.search.trim().toLowerCase();
    const list = state.incidents.filter((inc) => {
      if (state.year && !inc.date.startsWith(state.year)) return false;
      if (state.access && !(inc.initial_access || []).includes(state.access)) return false;
      if (state.impact && !(inc.impact_categories || []).includes(state.impact)) return false;
      if (state.service && !(inc.aws_services || []).includes(state.service)) return false;
      if (state.api && !(inc.cloudtrail_apis || []).includes(state.api)) return false;
      if (state.ai === "true" && inc.ai_assisted !== true) return false;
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

  function renderYearCounts() {
    const counts = new Map();
    state.incidents.forEach((inc) => {
      const y = inc.date.slice(0, 4);
      counts.set(y, (counts.get(y) || 0) + 1);
    });
    const years = Array.from(counts.keys()).sort();
    els.yearCounts.innerHTML =
      "By year: " +
      years
        .map((yr) => {
          const label = `${yr} (${counts.get(yr)})`;
          const inner = state.year === yr ? `<strong>${label}</strong>` : label;
          return `<a href="#" data-year="${yr}">${inner}</a>`;
        })
        .join(" · ");

    els.yearCounts.querySelectorAll("a[data-year]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        const yr = a.getAttribute("data-year");
        state.year = state.year === yr ? "" : yr;
        els.yearFilter.value = state.year;
        render();
      });
    });
  }

  function openDetail(id) {
    const inc = state.incidents.find((x) => x.id === id);
    if (!inc) return;
    history.replaceState(null, "", `#incident=${encodeURIComponent(id)}`);
    els.dialogTitle.textContent = inc.name;
    els.dialogDate.textContent = inc.disclosed
      ? `${formatDate(inc.date)} (disclosed ${inc.disclosed})`
      : formatDate(inc.date);

    const rows = [
      `<dt>Root Cause</dt><dd>${formatProse(inc.summary.root_cause)}</dd>`,
      `<dt>Escalation Vector(s)</dt><dd>${formatProse(inc.summary.escalation)}</dd>`,
      `<dt>Impact</dt><dd>${formatProse(inc.summary.impact)}</dd>`,
    ];

    if (inc.initial_access?.length) rows.push(`<dt>Initial Access</dt><dd>${escapeHtml(inc.initial_access.join(", "))}</dd>`);
    if (inc.impact_categories?.length) rows.push(`<dt>Impact Categories</dt><dd>${escapeHtml(inc.impact_categories.join(", "))}</dd>`);
    if (inc.aws_services?.length) rows.push(`<dt>AWS Services</dt><dd>${escapeHtml(inc.aws_services.join(", "))}</dd>`);
    if (inc.cloudtrail_apis?.length) {
      const apiLinks = inc.cloudtrail_apis
        .map((api) => {
          const url = state.traildiscoverUrls[api] || `https://traildiscover.cloud/#${encodeURIComponent(api.replace(":", "-"))}`;
          return `<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(api)}</a>`;
        })
        .join(", ");
      rows.push(`<dt>CloudTrail APIs</dt><dd>${apiLinks}</dd>`);
    }
    if (inc.mitre_attack?.length) {
      const tLinks = inc.mitre_attack
        .map((t) => `<a href="https://attack.mitre.org/techniques/${t.replace(".", "/")}/" target="_blank" rel="noopener noreferrer">${escapeHtml(t)}</a>`)
        .join(", ");
      rows.push(`<dt>MITRE ATT&amp;CK</dt><dd>${tLinks}</dd>`);
    }
    if (inc.cves?.length) {
      const cLinks = inc.cves
        .map((c) => `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c)}</a>`)
        .join(", ");
      rows.push(`<dt>CVEs</dt><dd>${cLinks}</dd>`);
    }

    const srcList = inc.sources
      .map((s) => `<li><a href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.title)}</a>${s.tier ? ` (Tier ${s.tier})` : ""}</li>`)
      .join("");
    rows.push(`<dt>Sources</dt><dd><ul>${srcList}</ul></dd>`);
    rows.push(
      `<dt>YAML</dt><dd><a href="https://github.com/ramimac/aws-customer-security-incidents/blob/main/data/incidents/${encodeURIComponent(inc.id)}.yaml" target="_blank" rel="noopener noreferrer">data/incidents/${escapeHtml(inc.id)}.yaml</a></dd>`
    );

    els.dialogBody.innerHTML = `<dl>${rows.join("")}</dl>`;
    if (typeof els.dialog.showModal === "function") {
      if (!els.dialog.open) els.dialog.showModal();
    } else {
      els.dialog.setAttribute("open", "");
    }
  }

  function closeDetail() {
    if (typeof els.dialog.close === "function" && els.dialog.open) {
      els.dialog.close();
    } else {
      els.dialog.removeAttribute("open");
    }
    if (window.location.hash.startsWith("#incident=")) {
      history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }

  function renderTable(filtered) {
    if (!filtered.length) {
      els.tbody.innerHTML = `<tr><td colspan="6">No matching incidents.</td></tr>`;
      return;
    }

    els.tbody.innerHTML = filtered
      .map((inc) => {
        const sourcesHtml = inc.sources
          .map((s) => `<a href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.title)}</a>`)
          .join(", ");
        return `
          <tr>
            <td><a href="#incident=${encodeURIComponent(inc.id)}" data-detail="${escapeHtml(inc.id)}">${escapeHtml(inc.name)}</a></td>
            <td>${escapeHtml(formatDate(inc.date))}</td>
            <td>${formatProse(inc.summary.root_cause)}</td>
            <td>${formatProse(inc.summary.escalation)}</td>
            <td>${formatProse(inc.summary.impact)}</td>
            <td>${sourcesHtml}</td>
          </tr>
        `;
      })
      .join("");

    els.tbody.querySelectorAll("a[data-detail]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDetail(a.getAttribute("data-detail"));
      });
    });
  }

  function render() {
    const filtered = getFilteredIncidents();
    els.statTotal.textContent = String(state.incidents.length);
    els.statFiltered.textContent = String(filtered.length);
    els.resetBtn.hidden = !(state.search || state.year || state.access || state.impact || state.service || state.api || state.ai);
    renderYearCounts();
    renderTable(filtered);
  }

  function bindControls() {
    els.searchInput.addEventListener("input", (e) => { state.search = e.target.value; render(); });
    els.yearFilter.addEventListener("change", (e) => { state.year = e.target.value; render(); });
    els.accessFilter.addEventListener("change", (e) => { state.access = e.target.value; render(); });
    els.impactFilter.addEventListener("change", (e) => { state.impact = e.target.value; render(); });
    els.serviceFilter.addEventListener("change", (e) => { state.service = e.target.value; render(); });
    els.apiFilter.addEventListener("change", (e) => { state.api = e.target.value; render(); });
    els.aiFilter.addEventListener("change", (e) => { state.ai = e.target.value; render(); });
    els.sortSelect.addEventListener("change", (e) => { state.sort = e.target.value; render(); });
    els.resetBtn.addEventListener("click", () => {
      state.search = state.year = state.access = state.impact = state.service = state.api = state.ai = "";
      els.searchInput.value = els.yearFilter.value = els.accessFilter.value = els.impactFilter.value = els.serviceFilter.value = els.apiFilter.value = els.aiFilter.value = "";
      render();
    });
    els.dialogClose.addEventListener("click", closeDetail);
    els.dialog.addEventListener("cancel", closeDetail);
    els.copyLinkBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(window.location.href);
        els.copyLinkBtn.textContent = "Copied";
        setTimeout(() => (els.copyLinkBtn.textContent = "Copy permalink"), 1200);
      } catch {
        els.copyLinkBtn.textContent = "Copy failed";
      }
    });
  }

  async function boot() {
    bindControls();
    try {
      const res = await fetch("data/incidents.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = await res.json();
      state.incidents = payload.incidents || [];
      state.traildiscoverUrls = payload.traildiscover_urls || {};
      els.schemaVersion.textContent = `v${payload.schema_version || "1.0"}`;
      const years = state.incidents.map((i) => i.date.slice(0, 4)).sort();
      els.statRange.textContent = years.length ? `${years[0]}-${years[years.length - 1]}` : "—";
      els.statSources.textContent = String(state.incidents.reduce((s, i) => s + (i.sources?.length || 0), 0));
      buildFilterOptions();
      render();
      if (window.location.hash.startsWith("#incident=")) {
        openDetail(decodeURIComponent(window.location.hash.slice("#incident=".length)));
      }
    } catch (err) {
      els.tbody.innerHTML = `<tr><td colspan="6">Failed to load data (${escapeHtml(err.message)}).</td></tr>`;
    }
  }

  boot();
})();
