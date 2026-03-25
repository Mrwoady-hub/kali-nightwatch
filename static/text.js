const outputNode = document.querySelector("#terminal-output");
const statusNode = document.querySelector("#status");
const hostNode = document.querySelector("#host-name");
const capturedAtNode = document.querySelector("#captured-at");
const threatLevelNode = document.querySelector("#threat-level");
const refreshButton = document.querySelector("#refresh-button");
const autoRefreshToggle = document.querySelector("#autorefresh-toggle");

let autoRefreshTimer = null;

function section(title, lines) {
  return [`== ${title} ==`, ...lines, ""].join("\n");
}

function formatInterfaces(items) {
  if (!items.length) return ["no interfaces"];
  return items.map(
    (item) =>
      `${item.name.padEnd(10)} state=${item.state.padEnd(8)} addrs=${item.addresses.join(", ") || "none"}`,
  );
}

function formatNeighbors(items) {
  if (!items.length) return ["no neighbors"];
  return items.map(
    (item) =>
      `${item.target} dev=${item.device || "?"} mac=${item.mac || "?"} state=${item.state}`,
  );
}

function formatRoutes(items) {
  if (!items.length) return ["no routes"];
  return items.map(
    (item) => `${item.destination} via=${item.via || "direct"} dev=${item.dev || "?"}`,
  );
}

function formatSockets(items) {
  if (!items.length) return ["no sockets"];
  return items.map(
    (item) => `${item.protocol.padEnd(4)} ${item.state.padEnd(7)} ${item.local} -> ${item.peer}`,
  );
}

function formatDevices(items) {
  if (!items.length) return ["no devices"];
  return items.map(
    (item) =>
      `${item.device.padEnd(10)} type=${item.type.padEnd(8)} state=${item.state} conn=${item.connection || "-"}`,
  );
}

function extractPort(localAddress) {
  const match = String(localAddress).match(/:(\d+)\]?$/);
  return match ? match[1] : "";
}

function formatWatchlist(items) {
  const watchedPorts = new Set(["21", "22", "23", "80", "443", "445", "3306", "3389", "5432", "5900", "6379", "8080"]);
  const findings = items.filter((item) => watchedPorts.has(extractPort(item.local)));
  if (!findings.length) return ["watchlist quiet"];
  return findings.map((item) => `flag ${item.protocol} ${item.local}`);
}

function buildScreen(payload) {
  const { panels } = payload;
  const recentEvents = (payload.recent_events || []).map(
    (event) => `${event.level.padEnd(5)} ${event.captured_at} ${event.message}`,
  );
  const insights = payload.insights || {};
  const collection = payload.collection || {};
  const failedPanels = (collection.failed_panels || []).map(
    (panel) => `${panel.name} error=${panel.error}`,
  );
  return [
    section("collection", [
      `status=${collection.status || "healthy"} failed=${collection.failed_count ?? 0}`,
      ...(failedPanels.length ? failedPanels : ["all data sources healthy"]),
    ]),
    section("operator summary", [
      `threat score=${insights.threat_score ?? 0} level=${insights.threat_level || "low"}`,
      `gateway=${insights.gateway || "none"} primary_device=${insights.primary_device || "unknown"}`,
      `services=${insights.service_count ?? "n/a"} watched_ports=${(insights.watched_ports || []).length}`,
      ...(insights.notes || ["No insight notes"]),
    ]),
    section("event log", recentEvents.length ? recentEvents : ["no persisted events"]),
    section("recent changes", payload.changes?.items || ["no change data"]),
    section("interfaces", formatInterfaces(panels.interfaces.summary || [])),
    section("neighbors", formatNeighbors(panels.neighbors.summary || [])),
    section("routes", formatRoutes(panels.routes.summary || [])),
    section("listening sockets", formatSockets(panels.sockets.summary || [])),
    section("watchlist", formatWatchlist(panels.sockets.summary || [])),
    section("device status", formatDevices(panels.devices.summary || [])),
  ].join("\n");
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
  statusNode.textContent = "refreshing local snapshot";
  refreshButton.disabled = true;
  try {
    const response = await fetch("/api/snapshot");
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const payload = await response.json();
    hostNode.textContent = payload.hostname;
    capturedAtNode.textContent = new Date(payload.captured_at).toLocaleTimeString();
    threatLevelNode.textContent = `${payload.insights?.threat_level || "low"}:${payload.insights?.threat_score ?? 0}`;
    outputNode.textContent = buildScreen(payload);
    statusNode.textContent = `snapshot updated | history=${payload.history_size}`;
  } catch (error) {
    statusNode.textContent = `refresh failed: ${error.message}`;
  } finally {
    refreshButton.disabled = false;
  }
}

refreshButton.addEventListener("click", loadSnapshot);
autoRefreshToggle.addEventListener("change", syncAutoRefresh);
syncAutoRefresh();
loadSnapshot();
