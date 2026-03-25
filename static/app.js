const statusNode = document.querySelector("#status");
const hostNode = document.querySelector("#host-name");
const capturedAtNode = document.querySelector("#captured-at");
const refreshButton = document.querySelector("#refresh-button");
const autoRefreshToggle = document.querySelector("#autorefresh-toggle");
const filterInput = document.querySelector("#filter-input");
const watchlistRoot = document.querySelector("#watchlist");
const watchCount = document.querySelector("#watch-count");
const changesRoot = document.querySelector("#changes");
const changeCount = document.querySelector("#change-count");
const eventsRoot = document.querySelector("#events");
const eventCount = document.querySelector("#event-count");
const threatScore = document.querySelector("#threat-score");
const threatLevel = document.querySelector("#threat-level");
const gatewayNode = document.querySelector("#gateway");
const primaryDeviceNode = document.querySelector("#primary-device");
const serviceCountNode = document.querySelector("#service-count");
const watchedCountNode = document.querySelector("#watched-count");
const insightNoteNode = document.querySelector("#insight-note");
const connectedDevicesNode = document.querySelector("#connected-devices");
const collectionBanner = document.querySelector("#collection-banner");
const collectionStatus = document.querySelector("#collection-status");
const collectionDetail = document.querySelector("#collection-detail");

let autoRefreshTimer = null;

const panels = {
  interfaces: {
    root: document.querySelector("#interfaces"),
    count: document.querySelector("#interface-count"),
    render(summary) {
      return summary.map(
        (item) => `
          <div class="item">
            <strong>${escapeHtml(item.name)} <span class="meta">(${escapeHtml(item.state)})</span></strong>
            <div class="meta">${escapeHtml(item.addresses.join(" | ") || "No addresses")}</div>
          </div>
        `,
      );
    },
  },
  neighbors: {
    root: document.querySelector("#neighbors"),
    count: document.querySelector("#neighbor-count"),
    render(summary) {
      return summary.map(
        (item) => `
          <div class="item">
            <strong>${escapeHtml(item.target)}</strong>
            <div class="meta">dev ${escapeHtml(item.device || "?")} | mac ${escapeHtml(item.mac || "?")} | ${escapeHtml(item.state)}</div>
          </div>
        `,
      );
    },
  },
  routes: {
    root: document.querySelector("#routes"),
    count: document.querySelector("#route-count"),
    render(summary) {
      return summary.map(
        (item) => `
          <div class="item">
            <strong>${escapeHtml(item.destination)}</strong>
            <div class="meta">via ${escapeHtml(item.via || "direct")} | dev ${escapeHtml(item.dev || "?")}</div>
          </div>
        `,
      );
    },
  },
  sockets: {
    root: document.querySelector("#sockets"),
    count: document.querySelector("#socket-count"),
    render(summary) {
      return summary.map(
        (item) => `
          <div class="item">
            <strong>${escapeHtml(item.protocol)} <span class="meta">${escapeHtml(item.state)}</span></strong>
            <div class="meta">${escapeHtml(item.local)} -> ${escapeHtml(item.peer)}</div>
            <div class="meta">${escapeHtml(item.process || "process unavailable")}</div>
          </div>
        `,
      );
    },
  },
  devices: {
    root: document.querySelector("#devices"),
    count: document.querySelector("#device-count"),
    render(summary) {
      return summary.map(
        (item) => `
          <div class="item">
            <strong>${escapeHtml(item.device)} <span class="meta">${escapeHtml(item.type)}</span></strong>
            <div class="meta">${escapeHtml(item.state)} | ${escapeHtml(item.connection || "no connection")}</div>
          </div>
        `,
      );
    },
  },
};

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderPanel(panelName, panelData) {
  const panel = panels[panelName];
  const summary = Array.isArray(panelData.summary) ? panelData.summary : [];
  panel.count.textContent = String(summary.length);

  if (!panelData.ok) {
    panel.root.innerHTML = `
      <div class="item error">
        <strong>Command failed</strong>
        <div class="meta">${escapeHtml(panelData.error || panelData.stderr || "Unknown error")}</div>
        <div class="meta">${escapeHtml((panelData.command || []).join(" "))}</div>
      </div>
    `;
    return;
  }

  if (summary.length === 0) {
    panel.root.innerHTML = `
      <div class="item">
        <strong>No data</strong>
        <div class="meta">The command ran, but there was nothing interesting to show.</div>
      </div>
    `;
    return;
  }

  panel.root.innerHTML = panel.render(summary).join("");
}

function renderWatchlist(findings) {
  const items = Array.isArray(findings) ? findings : [];
  const findingsToRender = items.slice(0, 8);
  watchCount.textContent = String(findings.length);

  if (findingsToRender.length === 0) {
    watchlistRoot.innerHTML = `
      <div class="item">
        <strong>Quiet enough</strong>
        <div class="meta">Nothing from the quick-watch port list is listening right now.</div>
      </div>
    `;
    return;
  }

  watchlistRoot.innerHTML = findingsToRender
    .map(
      (item) => `
        <div class="item error">
          <strong>${escapeHtml(item.protocol)} ${escapeHtml(item.local)} :${escapeHtml(item.port)}</strong>
          <div class="meta">${escapeHtml(item.note)}</div>
        </div>
      `,
    )
    .join("");
}

function renderChanges(changes) {
  const items = Array.isArray(changes.items) ? changes.items : [];
  changeCount.textContent = String(changes.count || items.length);

  changesRoot.innerHTML = items
    .map((item) => {
      const isAlert = item.startsWith("+");
      return `
        <div class="item ${isAlert ? "error" : ""}">
          <strong>${escapeHtml(item)}</strong>
        </div>
      `;
    })
    .join("");
}

function renderEvents(events) {
  const items = Array.isArray(events) ? events : [];
  eventCount.textContent = String(items.length);

  if (!items.length) {
    eventsRoot.innerHTML = `
      <div class="item">
        <strong>No persisted events yet</strong>
        <div class="meta">Refreshes and detected deltas will be stored here.</div>
      </div>
    `;
    return;
  }

  eventsRoot.innerHTML = items
    .map(
      (event) => `
        <div class="item ${event.level === "alert" ? "error" : ""}">
          <strong>${escapeHtml(event.message)}</strong>
          <div class="meta">${escapeHtml(new Date(event.captured_at).toLocaleTimeString())}</div>
        </div>
      `,
    )
    .join("");
}

function renderInsights(insights) {
  threatScore.textContent = String(insights.threat_score ?? 0);
  threatLevel.textContent = `${insights.threat_level || "low"} risk`;
  gatewayNode.textContent = insights.gateway || "none";
  primaryDeviceNode.textContent = `device ${insights.primary_device || "unknown"}`;
  serviceCountNode.textContent = insights.service_count == null ? "n/a" : String(insights.service_count);
  watchedCountNode.textContent = `${(insights.watched_ports || []).length} watched ports`;
  insightNoteNode.textContent = (insights.notes || ["No insight yet"])[0];
  connectedDevicesNode.textContent =
    insights.connected_devices == null ? "device count unavailable" : `${insights.connected_devices} connected devices`;
}

function renderCollection(collection) {
  const failedPanels = Array.isArray(collection.failed_panels) ? collection.failed_panels : [];
  const isHealthy = collection.status !== "partial";
  collectionBanner.classList.toggle("hidden", isHealthy);
  if (isHealthy) {
    return;
  }

  collectionStatus.textContent = `Partial data: ${failedPanels.length} source${failedPanels.length === 1 ? "" : "s"} unavailable`;
  collectionDetail.textContent = failedPanels
    .map((panel) => `${panel.name}: ${panel.error}`)
    .join(" | ");
}

function applyFilter() {
  const query = filterInput.value.trim().toLowerCase();
  document.querySelectorAll(".list .item").forEach((item) => {
    const matches = !query || item.textContent.toLowerCase().includes(query);
    item.classList.toggle("hidden", !matches);
  });
}

function updateStatus(message) {
  statusNode.innerHTML = `<span class="pulse"></span>${escapeHtml(message)}`;
}

function syncAutoRefresh() {
  if (autoRefreshTimer) {
    window.clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }

  if (autoRefreshToggle.checked) {
    autoRefreshTimer = window.setInterval(loadSnapshot, 5000);
  }
}

async function loadSnapshot() {
  updateStatus("Refreshing local snapshot.");
  refreshButton.disabled = true;

  try {
    const response = await fetch("/api/snapshot");
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const payload = await response.json();
    hostNode.textContent = payload.hostname;
    capturedAtNode.textContent = new Date(payload.captured_at).toLocaleTimeString();
    renderInsights(payload.insights || {});
    renderCollection(payload.collection || { status: "healthy", failed_panels: [] });

    Object.entries(payload.panels).forEach(([name, data]) => {
      renderPanel(name, data);
    });
    renderWatchlist(payload.insights?.watched_ports || []);
    renderChanges(payload.changes || { count: 0, items: ["No changes since last snapshot."] });
    renderEvents(payload.recent_events || []);
    applyFilter();

    updateStatus(`Snapshot updated. History depth ${payload.history_size}.`);
  } catch (error) {
    updateStatus(`Refresh failed: ${error.message}`);
  } finally {
    refreshButton.disabled = false;
  }
}

refreshButton.addEventListener("click", loadSnapshot);
autoRefreshToggle.addEventListener("change", syncAutoRefresh);
filterInput.addEventListener("input", applyFilter);
syncAutoRefresh();
loadSnapshot();
