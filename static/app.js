/* Linux Network Emulator Web UI client */

const state = {
  selectedPcap: null,
  selectedReport: null,
  activeModalReport: null,
  showingRawMarkdown: false,
  captureRunning: { ingress: false, egress: false, combined: false },
  mitmRunning: false,
  pollTimer: null,
  jobTimer: null,
  initializedForm: false,
};

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg, isError = false) {
  const el = $("toast");
  el.textContent = msg;
  el.style.background = isError ? "var(--danger)" : "var(--primary)";
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || data.message || `HTTP ${res.status}`);
  }
  return data;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function summarizeThrottle(t) {
  const parts = [];
  if (t.download_mbps > 0) parts.push(`Down ${t.download_mbps}M`);
  if (t.upload_mbps > 0) parts.push(`Up ${t.upload_mbps}M`);
  if (t.delay_ms > 0) parts.push(`Delay ${t.delay_ms}ms`);
  if (t.jitter_ms > 0) parts.push(`Jitter ${t.jitter_ms}ms`);
  if (t.loss_pct > 0) parts.push(`Loss ${t.loss_pct}%`);
  if (t.reorder_pct > 0) parts.push(`Reorder ${t.reorder_pct}%`);
  if (t.duplicate_pct > 0) parts.push(`Dup ${t.duplicate_pct}%`);
  if (t.corrupt_pct > 0) parts.push(`Corrupt ${t.corrupt_pct}%`);
  return parts.length ? parts.join(" · ") : "Unthrottled";
}

function fillThrottleForm(t) {
  const fields = [
    "download_mbps",
    "upload_mbps",
    "delay_ms",
    "jitter_ms",
    "loss_pct",
    "reorder_pct",
    "duplicate_pct",
    "corrupt_pct",
  ];
  for (const key of fields) {
    if ($(key) && t[key] !== undefined) {
      $(key).value = t[key];
    }
  }
}

function renderStatus(data) {
  const cfg = data.config;
  $("iface-subtitle").textContent =
    `WAN: ${cfg.wan_interface} → IFB: ${cfg.ifb_interface} → AP: ${cfg.ap_interface} (${cfg.ap_ssid} · ${cfg.ap_ip})`;
  $("dry-run-badge").classList.toggle("hidden", !cfg.dry_run);

  // Service pills
  const pills = Object.entries(data.services || {})
    .map(([name, status]) => {
      const active = String(status).startsWith("active");
      return `<span class="svc-pill ${active ? "svc-active" : ""}" title="${escapeHtml(status)}">${escapeHtml(name)}: ${escapeHtml(status)}</span>`;
    })
    .join("");
  $("service-pills").innerHTML = pills;

  // Live bandwidth
  const bw = data.bandwidth || {};
  $("rx-rate").textContent = `${Number(bw.rx_kbps || 0).toFixed(1)} KB/s`;
  $("tx-rate").textContent = `${Number(bw.tx_kbps || 0).toFixed(1)} KB/s`;

  // Throttle state
  if (data.throttle) {
    $("active-throttle-summary").textContent = summarizeThrottle(data.throttle);
    if (!state.initializedForm) {
      fillThrottleForm(data.throttle);
      state.initializedForm = true;
    }
  }

  // TC rules
  if (data.tc_rules) {
    const r = data.tc_rules;
    $("tc-rules-pre").textContent =
      `[Download / ${cfg.ifb_interface}]\n${r.ifb_qdisc}\n\n` +
      `[Upload / ${cfg.wan_interface}]\n${r.wan_qdisc}\n\n` +
      `[Ingress Mirror]\n${r.wan_ingress_filter}`;
  }

  // Capture status
  const capNames = { ingress: "Ingress", egress: "Egress", combined: "Combined" };
  for (const dir of ["ingress", "egress", "combined"]) {
    const cap = data.capture?.[dir];
    if (!cap) continue;
    state.captureRunning[dir] = !!cap.running;
    const badge = $(`${dir}-status`);
    const btn = $(`btn-toggle-${dir}`);
    const pathEl = $(`${dir}-file`);
    const labelName = capNames[dir];

    if (cap.running) {
      badge.textContent = `Recording (${cap.elapsed_sec}s · ${formatSize(cap.size_bytes)})`;
      badge.className = "cap-badge cap-running";
      btn.textContent = `Stop ${labelName} Capture`;
      btn.classList.add("btn-danger");
    } else {
      badge.textContent = "Stopped";
      badge.className = "cap-badge cap-stopped";
      btn.textContent = `Start ${labelName} Capture`;
      btn.classList.remove("btn-danger");
    }
    pathEl.textContent = cap.filepath ? `Saving to: ${cap.filepath}` : "";
  }

  // Blackout simulator status
  const bo = data.blackout;
  if (bo) {
    const badge = $("blackout-badge");
    $("btn-blackout-stop").disabled = !bo.running;
    if (!bo.running) {
      badge.textContent = "Idle";
      badge.className = "cap-badge cap-idle";
    } else if (bo.in_blackout) {
      badge.textContent = `BLACKOUT ACTIVE — restoring in ${bo.phase_remaining_sec}s (cycle #${bo.cycles_completed + 1})`;
      badge.className = "cap-badge cap-blackout";
    } else {
      badge.textContent = `ONLINE — next drop in ${bo.phase_remaining_sec}s (completed: ${bo.cycles_completed})`;
      badge.className = "cap-badge cap-running";
    }
  }

  // mitmproxy status
  const mitm = data.mitm;
  if (mitm) {
    state.mitmRunning = !!mitm.running;
    const badge = $("mitm-badge");
    const btn = $("btn-toggle-mitm");
    const webLink = $("btn-open-mitmweb");
    const infoEl = $("mitm-info");
    if (mitm.running) {
      badge.textContent = `Active :${mitm.listen_port} (${mitm.elapsed_sec}s)`;
      badge.className = "cap-badge cap-running";
      btn.textContent = "Disable mitmproxy";
      btn.classList.remove("btn-primary");
      btn.classList.add("btn-danger");
      const host = window.location.hostname || "127.0.0.1";
      webLink.href = `http://${host}:${mitm.web_port}`;
      webLink.classList.remove("hidden");
      infoEl.textContent = mitm.flow_file ? `Saving decrypted flows to: ${mitm.flow_file}` : `Listening on :${mitm.listen_port}`;
    } else {
      badge.textContent = mitm.installed ? "Stopped" : "Not Installed";
      badge.className = "cap-badge cap-stopped";
      btn.textContent = "Enable mitmproxy";
      btn.classList.add("btn-primary");
      btn.classList.remove("btn-danger");
      webLink.classList.add("hidden");
      infoEl.textContent = mitm.installed
        ? `Transparent HTTP/HTTPS proxy (ports 80/443 → :${mitm.listen_port})`
        : "Install mitmproxy on host (apt install mitmproxy) to enable HTTPS inspection.";
    }
  }

  // Status logs
  const logBox = $("status-log");
  const atBottom = logBox.scrollTop + logBox.clientHeight >= logBox.scrollHeight - 20;
  logBox.textContent = (data.logs || [])
    .map((e) => `[${e.timestamp}] ${e.level}: ${e.message}`)
    .join("\n");
  if (atBottom) {
    logBox.scrollTop = logBox.scrollHeight;
  }
}

async function refreshStatus() {
  try {
    const data = await api("/api/status");
    renderStatus(data);
  } catch (err) {
    console.error("Status poll failed:", err);
  }
}

async function refreshDevices() {
  try {
    const data = await api("/api/devices");
    $("device-count").textContent = `${data.count} device${data.count === 1 ? "" : "s"} connected`;
    const tbody = $("devices-tbody");
    if (!data.devices.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No devices connected</td></tr>';
      return;
    }
    tbody.innerHTML = data.devices
      .map(
        (d) => `
      <tr>
        <td><code>${escapeHtml(d.mac)}</code></td>
        <td><code>${escapeHtml(d.ip)}</code></td>
        <td>${escapeHtml(d.hostname)}</td>
        <td>${escapeHtml(d.connected)}</td>
      </tr>`
      )
      .join("");
  } catch (err) {
    showToast(`Failed to refresh devices: ${err.message}`, true);
  }
}

async function refreshPcaps() {
  try {
    const data = await api("/api/pcaps");
    $("pcap-count").textContent = `${data.count} file(s) found`;
    const tbody = $("pcaps-tbody");
    if (!data.files.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No .pcap files in sessions/</td></tr>';
      state.selectedPcap = null;
      $("btn-generate-summary").disabled = true;
      return;
    }
    tbody.innerHTML = data.files
      .map((f) => {
        const sel = f.filename === state.selectedPcap ? "selected" : "";
        return `
        <tr class="${sel}" data-pcap="${escapeHtml(f.filename)}">
          <td><code>${escapeHtml(f.filename)}</code></td>
          <td>${escapeHtml(f.size_human)}</td>
          <td>${escapeHtml(f.captured)}</td>
          <td><a class="btn btn-sm" href="/api/pcaps/${encodeURIComponent(f.filename)}/download" onclick="event.stopPropagation()">PCAP</a></td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-pcap]").forEach((row) => {
      row.addEventListener("click", () => {
        state.selectedPcap = row.dataset.pcap;
        tbody.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
        row.classList.add("selected");
        $("btn-generate-summary").disabled = false;
      });
    });
  } catch (err) {
    showToast(`Failed to load PCAPs: ${err.message}`, true);
  }
}

async function refreshReports() {
  try {
    const data = await api("/api/reports");
    const tbody = $("reports-tbody");
    if (!data.reports.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-cell">No summary reports yet</td></tr>';
      state.selectedReport = null;
      $("btn-open-report").disabled = true;
      $("btn-export-pdf-selected").disabled = true;
      return;
    }
    tbody.innerHTML = data.reports
      .map((r) => {
        const sel = r.filename === state.selectedReport ? "selected" : "";
        const pdfLink = r.has_pdf
          ? `<a class="btn btn-sm" href="/api/reports/${encodeURIComponent(r.pdf_filename)}/download" onclick="event.stopPropagation()">Download PDF</a>`
          : `<span class="muted-text">—</span>`;
        return `
        <tr class="${sel}" data-report="${escapeHtml(r.filename)}">
          <td><code>${escapeHtml(r.filename)}</code></td>
          <td>${escapeHtml(r.generated)}</td>
          <td>${pdfLink}</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-report]").forEach((row) => {
      row.addEventListener("click", () => {
        state.selectedReport = row.dataset.report;
        tbody.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
        row.classList.add("selected");
        $("btn-open-report").disabled = false;
        $("btn-export-pdf-selected").disabled = false;
      });
      row.addEventListener("dblclick", () => openReportModal(row.dataset.report));
    });
  } catch (err) {
    showToast(`Failed to load reports: ${err.message}`, true);
  }
}

async function loadReference() {
  try {
    const data = await api("/api/reference");
    $("reference-container").innerHTML = data.sections
      .map(
        (sec) => `
      <div class="ref-card">
        <h3>${escapeHtml(sec.title)}</h3>
        <p>${escapeHtml(sec.summary)}</p>
        <ul>
          ${sec.levels
            .map(([lvl, txt]) => `<li class="ref-level-${escapeHtml(lvl)}">${escapeHtml(txt)}</li>`)
            .join("")}
        </ul>
      </div>`
      )
      .join("");
  } catch (err) {
    $("reference-container").textContent = "Failed to load reference guide.";
  }
}

/* Lightweight safe Markdown -> HTML renderer for the preview modal */
function renderMarkdownSafe(md) {
  const lines = md.split("\n");
  let html = "";
  let i = 0;

  const fmtInline = (s) =>
    escapeHtml(s)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(?<!\*)\*([^*]+)\*(?!\*)/g, "<em>$1</em>");

  while (i < lines.length) {
    const raw = lines[i];
    const line = raw.trim();

    if (!line) {
      i++;
      continue;
    }
    if (line === "---" || line === "***") {
      html += "<hr />";
      i++;
      continue;
    }
    if (line.startsWith("```")) {
      const code = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        code.push(lines[i]);
        i++;
      }
      i++;
      html += `<pre><code>${escapeHtml(code.join("\n"))}</code></pre>`;
      continue;
    }
    if (line.startsWith("|") && i + 1 < lines.length && /^\|[\s:-]+\|/.test(lines[i + 1].trim())) {
      const hdr = line.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      html += "<table><thead><tr>" + hdr.map((c) => `<th>${fmtInline(c)}</th>`).join("") + "</tr></thead><tbody>";
      i += 2;
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        const cols = lines[i].trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        html += "<tr>" + cols.map((c) => `<td>${fmtInline(c)}</td>`).join("") + "</tr>";
        i++;
      }
      html += "</tbody></table>";
      continue;
    }
    if (line.startsWith("# ")) {
      html += `<h1>${fmtInline(line.slice(2))}</h1>`;
      i++;
      continue;
    }
    if (line.startsWith("## ")) {
      html += `<h2>${fmtInline(line.slice(3))}</h2>`;
      i++;
      continue;
    }
    if (line.startsWith("### ")) {
      html += `<h3>${fmtInline(line.slice(4))}</h3>`;
      i++;
      continue;
    }
    if (line.startsWith("- ") || line.startsWith("* ")) {
      html += "<ul>";
      while (i < lines.length && (lines[i].trim().startsWith("- ") || lines[i].trim().startsWith("* "))) {
        html += `<li>${fmtInline(lines[i].trim().slice(2))}</li>`;
        i++;
      }
      html += "</ul>";
      continue;
    }
    html += `<p>${fmtInline(line)}</p>`;
    i++;
  }
  return html;
}

async function openReportModal(filename) {
  try {
    const data = await api(`/api/reports/${encodeURIComponent(filename)}`);
    state.activeModalReport = filename;
    state.showingRawMarkdown = false;
    $("modal-title").textContent = filename;
    $("modal-rendered").innerHTML = renderMarkdownSafe(data.content);
    $("modal-raw").textContent = data.content;
    $("modal-rendered").classList.remove("hidden");
    $("modal-raw").classList.add("hidden");
    $("btn-modal-toggle-raw").textContent = "Raw Markdown";
    $("btn-modal-download-md").classList.remove("hidden");
    $("btn-modal-export-pdf").classList.remove("hidden");
    $("btn-modal-download-md").href = `/api/reports/${encodeURIComponent(filename)}/download`;

    const dlPdf = $("btn-modal-download-pdf");
    if (data.has_pdf && data.pdf_filename) {
      dlPdf.href = `/api/reports/${encodeURIComponent(data.pdf_filename)}/download`;
      dlPdf.classList.remove("hidden");
    } else {
      dlPdf.classList.add("hidden");
    }
    $("report-modal").classList.remove("hidden");
  } catch (err) {
    showToast(`Could not open report: ${err.message}`, true);
  }
}

async function exportPdf(filename) {
  try {
    showToast("Generating PDF…");
    const res = await api(`/api/reports/${encodeURIComponent(filename)}/pdf`, { method: "POST" });
    showToast(`PDF saved: ${res.pdf_filename}`);
    await refreshReports();
    if (state.activeModalReport === filename) {
      const dlPdf = $("btn-modal-download-pdf");
      dlPdf.href = res.download_url;
      dlPdf.classList.remove("hidden");
    }
    // Trigger automatic download
    const a = document.createElement("a");
    a.href = res.download_url;
    a.download = res.pdf_filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } catch (err) {
    showToast(`PDF export failed: ${err.message}`, true);
  }
}

async function startSummaryJob() {
  if (!state.selectedPcap) return;
  $("btn-generate-summary").disabled = true;
  $("job-status-line").textContent = `Running summary for ${state.selectedPcap}…`;
  $("summary-output").textContent = "Starting analysis…\n";

  try {
    const { job_id } = await api("/api/pcaps/summarize", {
      method: "POST",
      body: JSON.stringify({ filename: state.selectedPcap }),
    });
    clearInterval(state.jobTimer);
    state.jobTimer = setInterval(async () => {
      try {
        const job = await api(`/api/jobs/${job_id}`);
        $("summary-output").textContent = job.lines.join("\n");
        $("summary-output").scrollTop = $("summary-output").scrollHeight;
        if (job.status === "done") {
          clearInterval(state.jobTimer);
          $("job-status-line").textContent = `✓ Done — ${job.output_file}`;
          $("btn-generate-summary").disabled = false;
          state.selectedReport = job.output_file;
          await refreshReports();
          await refreshStatus();
          showToast(`Summary created: ${job.output_file}`);
        } else if (job.status === "error") {
          clearInterval(state.jobTimer);
          $("job-status-line").textContent = `✗ Error: ${job.error}`;
          $("btn-generate-summary").disabled = false;
          showToast(`Summary failed: ${job.error}`, true);
        }
      } catch (err) {
        clearInterval(state.jobTimer);
        $("btn-generate-summary").disabled = false;
      }
    }, 500);
  } catch (err) {
    $("job-status-line").textContent = `✗ ${err.message}`;
    $("btn-generate-summary").disabled = false;
    showToast(err.message, true);
  }
}

function wireEvents() {
  // Dark mode
  const toggle = $("dark-mode-toggle");
  const savedTheme = localStorage.getItem("netem-theme");
  if (savedTheme === "dark") {
    document.body.classList.add("dark");
    toggle.checked = true;
  }
  toggle.addEventListener("change", () => {
    document.body.classList.toggle("dark", toggle.checked);
    localStorage.setItem("netem-theme", toggle.checked ? "dark" : "light");
  });

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      $(`tab-${btn.dataset.tab}`).classList.add("active");
      if (btn.dataset.tab === "pcap") {
        refreshPcaps();
        refreshReports();
      }
    });
  });

  // Devices & TC rules
  $("btn-refresh-devices").addEventListener("click", refreshDevices);
  $("btn-refresh-tc").addEventListener("click", async () => {
    await api("/api/tc-rules");
    $("tc-rules-details").open = true;
    await refreshStatus();
  });

  // Throttle form
  $("throttle-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      download_mbps: parseFloat($("download_mbps").value) || 0,
      upload_mbps: parseFloat($("upload_mbps").value) || 0,
      delay_ms: parseFloat($("delay_ms").value) || 0,
      jitter_ms: parseFloat($("jitter_ms").value) || 0,
      loss_pct: parseFloat($("loss_pct").value) || 0,
      reorder_pct: parseFloat($("reorder_pct").value) || 0,
      duplicate_pct: parseFloat($("duplicate_pct").value) || 0,
      corrupt_pct: parseFloat($("corrupt_pct").value) || 0,
    };
    try {
      const res = await api("/api/throttle/apply", { method: "POST", body: JSON.stringify(payload) });
      showToast(res.message, !res.ok);
      await refreshStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("btn-reset-throttle").addEventListener("click", async () => {
    try {
      const res = await api("/api/throttle/reset", { method: "POST" });
      fillThrottleForm(res.settings);
      showToast(res.message);
      await refreshStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await api(`/api/throttle/preset/${btn.dataset.preset}`, { method: "POST" });
        if (res.settings) fillThrottleForm(res.settings);
        showToast(res.message, !res.ok);
        await refreshStatus();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  });

  // Captures
  const capturePayload = (direction) => ({
    direction,
    label: $("capture-label").value.trim(),
    auto_stop_sec: parseInt($("autostop-sec").value, 10) || 0,
    auto_stop_mb: parseFloat($("autostop-mb").value) || 0,
  });

  $("btn-toggle-ingress").addEventListener("click", async () => {
    const endpoint = state.captureRunning.ingress ? "/api/capture/stop" : "/api/capture/start";
    const res = await api(endpoint, { method: "POST", body: JSON.stringify(capturePayload("ingress")) });
    showToast(res.message || "Updated ingress capture", res.ok === false);
    await refreshStatus();
    await refreshPcaps();
  });

  $("btn-toggle-egress").addEventListener("click", async () => {
    const endpoint = state.captureRunning.egress ? "/api/capture/stop" : "/api/capture/start";
    const res = await api(endpoint, { method: "POST", body: JSON.stringify(capturePayload("egress")) });
    showToast(res.message || "Updated egress capture", res.ok === false);
    await refreshStatus();
    await refreshPcaps();
  });

  $("btn-toggle-combined").addEventListener("click", async () => {
    const endpoint = state.captureRunning.combined ? "/api/capture/stop" : "/api/capture/start";
    const res = await api(endpoint, { method: "POST", body: JSON.stringify(capturePayload("combined")) });
    showToast(res.message || "Updated combined capture", res.ok === false);
    await refreshStatus();
    await refreshPcaps();
  });

  $("btn-start-both").addEventListener("click", async () => {
    const res = await api("/api/capture/start", { method: "POST", body: JSON.stringify(capturePayload("both")) });
    showToast(res.ok ? "Started both captures" : "One or more captures failed to start", !res.ok);
    await refreshStatus();
    await refreshPcaps();
  });

  $("btn-stop-both").addEventListener("click", async () => {
    await api("/api/capture/stop", { method: "POST", body: JSON.stringify({ direction: "all" }) });
    showToast("Stopped all captures");
    await refreshStatus();
    await refreshPcaps();
  });

  // Blackout simulator
  $("btn-blackout-start").addEventListener("click", async () => {
    try {
      const payload = {
        drop_sec: parseFloat($("blackout-drop-sec").value) || 5,
        interval_sec: parseFloat($("blackout-interval-sec").value) || 30,
        cycles: parseInt($("blackout-cycles").value, 10) || 0,
      };
      const res = await api("/api/blackout/start", { method: "POST", body: JSON.stringify(payload) });
      showToast(res.message, !res.ok);
      await refreshStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("btn-blackout-once").addEventListener("click", async () => {
    try {
      const drop_sec = parseFloat($("blackout-drop-sec").value) || 5;
      const res = await api("/api/blackout/once", { method: "POST", body: JSON.stringify({ drop_sec }) });
      showToast(res.message, !res.ok);
      await refreshStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("btn-blackout-stop").addEventListener("click", async () => {
    try {
      const res = await api("/api/blackout/stop", { method: "POST" });
      showToast(res.message);
      await refreshStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // mitmproxy HTTPS inspection
  $("btn-toggle-mitm").addEventListener("click", async () => {
    try {
      if (state.mitmRunning) {
        const res = await api("/api/mitm/stop", { method: "POST" });
        showToast(res.message, !res.ok);
      } else {
        const save_flows = $("mitm-save-flows").checked;
        const res = await api("/api/mitm/start", { method: "POST", body: JSON.stringify({ save_flows }) });
        showToast(res.message, !res.ok);
      }
      await refreshStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("btn-open-mitm-guide").addEventListener("click", async () => {
    try {
      const data = await api("/api/mitm/guide");
      state.activeModalReport = null;
      state.showingRawMarkdown = false;
      $("modal-title").textContent = "HTTPS Decryption Guide (mitmproxy)";
      $("modal-rendered").innerHTML = renderMarkdownSafe(data.content);
      $("modal-raw").textContent = data.content;
      $("modal-rendered").classList.remove("hidden");
      $("modal-raw").classList.add("hidden");
      $("btn-modal-toggle-raw").textContent = "Raw Markdown";
      $("btn-modal-download-md").classList.add("hidden");
      $("btn-modal-export-pdf").classList.add("hidden");
      $("btn-modal-download-pdf").classList.add("hidden");
      $("report-modal").classList.remove("hidden");
    } catch (err) {
      showToast(`Could not load guide: ${err.message}`, true);
    }
  });

  // Logs
  $("btn-clear-logs").addEventListener("click", async () => {
    await api("/api/logs/clear", { method: "POST" });
    await refreshStatus();
  });

  // PCAP Summary tab
  $("btn-refresh-pcaps").addEventListener("click", refreshPcaps);
  $("btn-generate-summary").addEventListener("click", startSummaryJob);
  $("btn-clear-summary-out").addEventListener("click", () => {
    $("summary-output").textContent = "";
    $("job-status-line").textContent = "";
  });
  $("btn-refresh-reports").addEventListener("click", refreshReports);
  $("btn-open-report").addEventListener("click", () => {
    if (state.selectedReport) openReportModal(state.selectedReport);
  });
  $("btn-export-pdf-selected").addEventListener("click", () => {
    if (state.selectedReport) exportPdf(state.selectedReport);
  });

  // Modal
  const closeModal = () => $("report-modal").classList.add("hidden");
  $("btn-modal-close").addEventListener("click", closeModal);
  $("modal-backdrop").addEventListener("click", closeModal);
  $("btn-modal-toggle-raw").addEventListener("click", () => {
    state.showingRawMarkdown = !state.showingRawMarkdown;
    $("modal-rendered").classList.toggle("hidden", state.showingRawMarkdown);
    $("modal-raw").classList.toggle("hidden", !state.showingRawMarkdown);
    $("btn-modal-toggle-raw").textContent = state.showingRawMarkdown ? "Formatted View" : "Raw Markdown";
  });
  $("btn-modal-export-pdf").addEventListener("click", () => {
    if (state.activeModalReport) exportPdf(state.activeModalReport);
  });
}

async function init() {
  wireEvents();
  await Promise.all([loadReference(), refreshStatus(), refreshDevices(), refreshPcaps(), refreshReports()]);
  state.pollTimer = setInterval(refreshStatus, 2000);
}

document.addEventListener("DOMContentLoaded", init);
