(() => {
  const MONTHS = [
    "", "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
  ];

  const TYPE_LABELS = {
    incident: "Incident",
    casestudy: "Case Study",
  };

  const TYPE_LONG_LABELS = {
    incident: "Customer Incident",
    casestudy: "Vendor Case Study",
  };

  const state = {
    incidents: [],
    casestudies: [],
    traildiscoverUrls: {},
    dataset: "all",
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
    datasetFilter: document.getElementById("dataset-filter"),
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
    const cleaned = String(text || "")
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

  function sortKey(item) {
    if (!item.date) return 0;
    const [y, m] = item.date.split("-");
    return Number(y) * 100 + (m ? Number(m) : 0);
  }

  function getActiveEntries() {
    if (state.dataset === "incident") return state.incidents;
    if (state.dataset === "casestudy") return state.casestudies;
    return [...state.incidents, ...state.casestudies];
  }

  function populateSelect(selectEl, values, currentValue) {
    selectEl.hidden = values.length === 0;
    const first = selectEl.options[0];
    selectEl.innerHTML = "";
    selectEl.appendChild(first);
    values.forEach((v) => {
      const opt = document.createElement("option");
      opt.value = v;
      opt.textContent = v;
      selectEl.appendChild(opt);
    });
    if (currentValue && values.includes(currentValue)) {
      selectEl.value = currentValue;
      return currentValue;
    }
    selectEl.value = "";
    return "";
  }

  function buildFilterOptions() {
    const active = getActiveEntries();
    const years = Array.from(new Set(active.map((i) => (i.date || "").slice(0, 4)).filter(Boolean))).sort().reverse();
    state.year = populateSelect(els.yearFilter, years, state.year);
    state.access = populateSelect(els.accessFilter, Array.from(new Set(active.flatMap((i) => i.initial_access || []))).sort(), state.access);
    state.impact = populateSelect(els.impactFilter, Array.from(new Set(active.flatMap((i) => i.impact_categories || []))).sort(), state.impact);
    state.service = populateSelect(els.serviceFilter, Array.from(new Set(active.flatMap((i) => i.aws_services || []))).sort(), state.service);
    state.api = populateSelect(els.apiFilter, Array.from(new Set(active.flatMap((i) => i.cloudtrail_apis || []))).sort(), state.api);

    const hasAi = active.some((i) => i.ai_assisted === true);
    els.aiFilter.hidden = !hasAi;
    if (!hasAi) {
      state.ai = "";
      els.aiFilter.value = "";
    }
  }

  function getFilteredEntries(active) {
    const q = state.search.trim().toLowerCase();
    const list = active.filter((item) => {
      if (state.year && !(item.date || "").startsWith(state.year)) return false;
      if (state.access && !(item.initial_access || []).includes(state.access)) return false;
      if (state.impact && !(item.impact_categories || []).includes(state.impact)) return false;
      if (state.service && !(item.aws_services || []).includes(state.service)) return false;
      if (state.api && !(item.cloudtrail_apis || []).includes(state.api)) return false;
      if (state.ai === "true" && item.ai_assisted !== true) return false;
      if (!q) return true;
      const summary = item.summary || {};
      const haystack = [
        item.name,
        TYPE_LABELS[item._type] || "",
        TYPE_LONG_LABELS[item._type] || "",
        item.date,
        formatDate(item.date),
        summary.root_cause || "",
        summary.escalation || "",
        summary.impact || "",
        ...(item.initial_access || []),
        ...(item.impact_categories || []),
        ...(item.aws_services || []),
        ...(item.cloudtrail_apis || []),
        ...(item.mitre_attack || []),
        ...(item.cves || []),
        ...(item.actors || []),
        ...(item.sources || []).map((s) => `${s.title || ""} ${s.url || ""}`),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    if (state.sort === "desc") {
      list.sort((a, b) => sortKey(b) - sortKey(a) || b.id.localeCompare(a.id) || a._type.localeCompare(b._type));
    } else if (state.sort === "asc") {
      list.sort((a, b) => sortKey(a) - sortKey(b) || a.id.localeCompare(b.id) || a._type.localeCompare(b._type));
    } else {
      list.sort((a, b) => a.name.localeCompare(b.name) || sortKey(b) - sortKey(a));
    }
    return list;
  }

  function renderYearCounts(active) {
    const counts = new Map();
    active.forEach((item) => {
      const y = (item.date || "").slice(0, 4);
      if (!y) return;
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

  function openDetail(type, id) {
    const collection = type === "casestudy" ? state.casestudies : state.incidents;
    const item = collection.find((x) => x.id === id);
    if (!item) return;

    const hashPrefix = type === "casestudy" ? "#casestudy=" : "#incident=";
    history.replaceState(null, "", `${hashPrefix}${encodeURIComponent(id)}`);
    els.dialogTitle.textContent = item.name;
    const dateStr = item.disclosed
      ? `${formatDate(item.date)} (disclosed ${item.disclosed})`
      : formatDate(item.date);
    els.dialogDate.textContent = `${TYPE_LONG_LABELS[type] || "Entry"} — ${dateStr}`;

    const summary = item.summary || {};
    const rows = [
      `<dt>Root Cause</dt><dd>${formatProse(summary.root_cause)}</dd>`,
      `<dt>Escalation Vector(s)</dt><dd>${formatProse(summary.escalation)}</dd>`,
      `<dt>Impact</dt><dd>${formatProse(summary.impact)}</dd>`,
    ];

    if (item.initial_access?.length) rows.push(`<dt>Initial Access</dt><dd>${escapeHtml(item.initial_access.join(", "))}</dd>`);
    if (item.impact_categories?.length) rows.push(`<dt>Impact Categories</dt><dd>${escapeHtml(item.impact_categories.join(", "))}</dd>`);
    if (item.aws_services?.length) rows.push(`<dt>AWS Services</dt><dd>${escapeHtml(item.aws_services.join(", "))}</dd>`);
    if (item.cloudtrail_apis?.length) {
      const apiLinks = item.cloudtrail_apis
        .map((api) => {
          const url = state.traildiscoverUrls[api] || `https://traildiscover.cloud/#${encodeURIComponent(api.replace(":", "-"))}`;
          return `<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(api)}</a>`;
        })
        .join(", ");
      rows.push(`<dt>CloudTrail APIs</dt><dd>${apiLinks}</dd>`);
    }
    if (item.mitre_attack?.length) {
      const tLinks = item.mitre_attack
        .map((t) => `<a href="https://attack.mitre.org/techniques/${t.replace(".", "/")}/" target="_blank" rel="noopener noreferrer">${escapeHtml(t)}</a>`)
        .join(", ");
      rows.push(`<dt>MITRE ATT&amp;CK</dt><dd>${tLinks}</dd>`);
    }
    if (item.cves?.length) {
      const cLinks = item.cves
        .map((c) => `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c)}</a>`)
        .join(", ");
      rows.push(`<dt>CVEs</dt><dd>${cLinks}</dd>`);
    }
    if (item.actors?.length) {
      rows.push(`<dt>Actors</dt><dd>${escapeHtml(item.actors.join(", "))}</dd>`);
    }
    if (item.ai_assisted === true) {
      rows.push(`<dt>AI-Assisted</dt><dd>Yes</dd>`);
    }

    const srcList = (item.sources || [])
      .map((s) => {
        const tier = s.tier ? ` (Tier ${s.tier})` : "";
        const arch = s.archive_url
          ? ` [<a href="${escapeHtml(s.archive_url)}" target="_blank" rel="noopener noreferrer">archive</a>]`
          : "";
        return `<li><a href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.title)}</a>${tier}${arch}</li>`;
      })
      .join("");
    rows.push(`<dt>Sources</dt><dd><ul>${srcList}</ul></dd>`);

    const yamlDir = type === "casestudy" ? "casestudies" : "incidents";
    rows.push(
      `<dt>YAML</dt><dd><a href="https://github.com/ramimac/aws-customer-security-incidents/blob/main/data/${yamlDir}/${encodeURIComponent(item.id)}.yaml" target="_blank" rel="noopener noreferrer">data/${yamlDir}/${escapeHtml(item.id)}.yaml</a></dd>`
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
    if (window.location.hash.startsWith("#incident=") || window.location.hash.startsWith("#casestudy=")) {
      history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }

  function openFromHash() {
    const hash = window.location.hash;
    if (hash.startsWith("#incident=")) {
      openDetail("incident", decodeURIComponent(hash.slice("#incident=".length)));
    } else if (hash.startsWith("#casestudy=")) {
      openDetail("casestudy", decodeURIComponent(hash.slice("#casestudy=".length)));
    }
  }

  function renderTable(filtered) {
    if (!filtered.length) {
      els.tbody.innerHTML = `<tr><td colspan="7">No matching entries.</td></tr>`;
      return;
    }

    els.tbody.innerHTML = filtered
      .map((item) => {
        const hashPrefix = item._type === "casestudy" ? "#casestudy=" : "#incident=";
        const typeLabel = TYPE_LABELS[item._type] || "Entry";
        const summary = item.summary || {};
        const sourcesHtml = (item.sources || [])
          .map((s) => `<a href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.title)}</a>`)
          .join(", ");
        return `
          <tr>
            <td><a href="${hashPrefix}${encodeURIComponent(item.id)}" data-type="${escapeHtml(item._type)}" data-detail="${escapeHtml(item.id)}">${escapeHtml(item.name)}</a></td>
            <td>${escapeHtml(typeLabel)}</td>
            <td>${escapeHtml(formatDate(item.date))}</td>
            <td>${formatProse(summary.root_cause)}</td>
            <td>${formatProse(summary.escalation)}</td>
            <td>${formatProse(summary.impact)}</td>
            <td>${sourcesHtml}</td>
          </tr>
        `;
      })
      .join("");

    els.tbody.querySelectorAll("a[data-detail]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDetail(a.getAttribute("data-type"), a.getAttribute("data-detail"));
      });
    });
  }

  function render() {
    const active = getActiveEntries();
    const filtered = getFilteredEntries(active);
    els.statTotal.textContent = String(active.length);
    els.statFiltered.textContent = String(filtered.length);
    const years = active.map((i) => (i.date || "").slice(0, 4)).filter(Boolean).sort();
    els.statRange.textContent = years.length ? `${years[0]}-${years[years.length - 1]}` : "—";
    els.statSources.textContent = String(active.reduce((s, i) => s + (i.sources?.length || 0), 0));
    els.resetBtn.hidden = !(
      state.dataset !== "all" ||
      state.search ||
      state.year ||
      state.access ||
      state.impact ||
      state.service ||
      state.api ||
      state.ai
    );
    renderYearCounts(active);
    renderTable(filtered);
  }

  function bindControls() {
    if (els.datasetFilter) {
      els.datasetFilter.addEventListener("change", (e) => {
        state.dataset = e.target.value;
        buildFilterOptions();
        render();
      });
    }
    els.searchInput.addEventListener("input", (e) => { state.search = e.target.value; render(); });
    els.yearFilter.addEventListener("change", (e) => { state.year = e.target.value; render(); });
    els.accessFilter.addEventListener("change", (e) => { state.access = e.target.value; render(); });
    els.impactFilter.addEventListener("change", (e) => { state.impact = e.target.value; render(); });
    els.serviceFilter.addEventListener("change", (e) => { state.service = e.target.value; render(); });
    els.apiFilter.addEventListener("change", (e) => { state.api = e.target.value; render(); });
    els.aiFilter.addEventListener("change", (e) => { state.ai = e.target.value; render(); });
    els.sortSelect.addEventListener("change", (e) => { state.sort = e.target.value; render(); });
    els.resetBtn.addEventListener("click", () => {
      state.dataset = "all";
      state.search = state.year = state.access = state.impact = state.service = state.api = state.ai = "";
      if (els.datasetFilter) els.datasetFilter.value = "all";
      els.searchInput.value = els.yearFilter.value = els.accessFilter.value = els.impactFilter.value = els.serviceFilter.value = els.apiFilter.value = els.aiFilter.value = "";
      buildFilterOptions();
      render();
    });
    els.dialogClose.addEventListener("click", closeDetail);
    els.dialog.addEventListener("cancel", closeDetail);
    window.addEventListener("hashchange", openFromHash);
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

  async function fetchOptionalJson(url) {
    try {
      const res = await fetch(url, { cache: "no-store" });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }

  async function boot() {
    bindControls();
    try {
      const [incRes, csPayload] = await Promise.all([
        fetch("data/incidents.json", { cache: "no-store" }),
        fetchOptionalJson("data/casestudies.json"),
      ]);
      if (!incRes.ok) throw new Error(`HTTP ${incRes.status}`);
      const incPayload = await incRes.json();

      state.incidents = (incPayload.incidents || []).map((item) => ({ ...item, _type: "incident" }));
      state.casestudies = (csPayload?.casestudies || []).map((item) => ({ ...item, _type: "casestudy" }));
      state.traildiscoverUrls = {
        ...(incPayload.traildiscover_urls || {}),
        ...(csPayload?.traildiscover_urls || {}),
      };

      if (els.datasetFilter) {
        els.datasetFilter.hidden = state.casestudies.length === 0;
      }

      els.schemaVersion.textContent = `v${incPayload.schema_version || csPayload?.schema_version || "1.0"}`;
      buildFilterOptions();
      render();
      openFromHash();
    } catch (err) {
      els.tbody.innerHTML = `<tr><td colspan="7">Failed to load data (${escapeHtml(err.message)}).</td></tr>`;
    }
  }

  boot();
})();
