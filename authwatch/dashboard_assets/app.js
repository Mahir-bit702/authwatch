"use strict";

const ui = Object.fromEntries(
  [
    "connectionStatus", "modeLabel", "sourceLabel", "postureLabel", "riskNumber",
    "radar", "radarPoints", "eventsMetric", "incidentsMetric", "criticalMetric",
    "mitreMetric", "replayButton", "exportButton", "previousButton", "nextButton",
    "sceneCounter", "incidentStage", "actLabel", "incidentId", "severityBadge",
    "incidentTitle", "incidentNarrative", "scoreRing", "incidentScore", "identityValue",
    "sourceValue", "timeValue", "recommendationList", "ruleChips", "timeline",
    "timelineCount", "mitreGrid", "tacticCount", "evidenceLedger", "evidenceCount",
    "lastUpdated", "toast"
  ].map((id) => [id, document.getElementById(id)])
);

let snapshot = null;
let selectedIncidentId = null;
let replayActive = false;
let replayCursor = 0;
let replayTimer = null;
let previousAlertCount = 0;

const severityOrder = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function replaceChildren(target, children) {
  target.replaceChildren(...children);
}

function formatTime(value, includeDate = true) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    ...(includeDate ? { month: "short", day: "2-digit" } : {}),
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  }).format(date);
}

function shortNumber(value) {
  return new Intl.NumberFormat().format(value || 0);
}

function postureFor(risk) {
  if (risk >= 85) return { label: "CRITICAL", className: "posture-critical" };
  if (risk >= 70) return { label: "HIGH", className: "posture-high" };
  if (risk >= 40) return { label: "ELEVATED", className: "posture-medium" };
  return { label: "CALM", className: "posture-calm" };
}

function severityClass(severity) {
  return `severity-${String(severity || "LOW").toLowerCase()}`;
}

function scoreClass(severity) {
  return `score-${String(severity || "LOW").toLowerCase()}`;
}

async function refresh() {
  try {
    const response = await fetch("/api/state", { cache: "no-store" });
    if (!response.ok) throw new Error(`Dashboard API returned ${response.status}`);
    const next = await response.json();
    if (next.alert_count > previousAlertCount && previousAlertCount !== 0) {
      showToast(`${next.alert_count - previousAlertCount} new authentication signal detected.`);
    }
    previousAlertCount = next.alert_count;
    snapshot = next;
    render();
  } catch (error) {
    renderConnection("ERROR");
    showToast(`Dashboard connection lost: ${error.message}`);
  }
}

function render() {
  if (!snapshot) return;
  renderConnection(snapshot.status);
  ui.modeLabel.textContent = snapshot.mode === "live" ? "LIVE WINDOWS MODE" : "FORENSIC REPLAY MODE";
  ui.sourceLabel.textContent = snapshot.source;
  ui.eventsMetric.textContent = shortNumber(snapshot.events_scanned);
  ui.incidentsMetric.textContent = shortNumber(snapshot.incident_count);
  ui.criticalMetric.textContent = shortNumber(snapshot.severity_counts.CRITICAL || 0);
  ui.mitreMetric.textContent = shortNumber(snapshot.mitre_technique_count);
  ui.lastUpdated.textContent = snapshot.last_checked
    ? `LAST FRAME ${formatTime(snapshot.last_checked)}`
    : "AWAITING FIRST FRAME";
  renderPosture(snapshot.highest_risk, snapshot.incidents);
  renderStory();
  renderMitre(snapshot.incidents);
  renderEvidence(snapshot.alerts);
  if (snapshot.error) showToast(snapshot.error);
}

function renderConnection(status) {
  const normalized = String(status || "LOADING").toLowerCase();
  ui.connectionStatus.className = `status-pill status-${normalized}`;
  ui.connectionStatus.replaceChildren(element("i"), document.createTextNode(` ${String(status || "CONNECTING")}`));
}

function renderPosture(risk, incidents) {
  const posture = postureFor(risk);
  ui.postureLabel.textContent = posture.label;
  ui.riskNumber.textContent = String(risk || 0).padStart(2, "0");
  ui.radar.className = `radar ${posture.className}`;
  const points = incidents.slice(0, 14).map((incident, index) => {
    const hash = [...incident.incident_id].reduce((total, char) => total + char.charCodeAt(0), index * 19);
    const point = element("i", `radar-point ${incident.severity.toLowerCase()}`);
    point.style.left = `${14 + (hash % 72)}%`;
    point.style.top = `${13 + ((hash * 7) % 72)}%`;
    point.style.animationDelay = `${(index % 5) * 0.28}s`;
    point.title = `${incident.severity}: ${incident.title}`;
    return point;
  });
  replaceChildren(ui.radarPoints, points);
}

function chronologicalScenes() {
  return snapshot ? [...snapshot.incidents].reverse() : [];
}

function renderStory() {
  const scenes = chronologicalScenes();
  if (!scenes.length) {
    renderEmptyStage();
    renderTimeline([], null);
    return;
  }

  if (replayActive) {
    replayCursor = Math.min(replayCursor, scenes.length - 1);
    const visible = scenes.slice(0, replayCursor + 1);
    const selected = scenes[replayCursor];
    selectedIncidentId = selected.incident_id;
    renderIncident(selected, replayCursor, scenes.length);
    renderTimeline(visible, selected.incident_id);
    return;
  }

  let selected = scenes.find((incident) => incident.incident_id === selectedIncidentId);
  if (!selected) {
    selected = scenes[scenes.length - 1];
    selectedIncidentId = selected.incident_id;
  }
  const index = scenes.findIndex((incident) => incident.incident_id === selectedIncidentId);
  renderIncident(selected, index, scenes.length);
  renderTimeline(scenes, selected.incident_id);
}

function renderEmptyStage() {
  ui.incidentStage.classList.add("empty-stage");
  ui.actLabel.textContent = "WAITING FOR THE FIRST SIGNAL";
  ui.incidentId.textContent = "AW-000000000000";
  ui.severityBadge.className = "severity-badge severity-low";
  ui.severityBadge.textContent = "NO INCIDENT";
  ui.incidentTitle.textContent = "The stage is quiet.";
  ui.incidentNarrative.textContent = "When AuthWatch correlates suspicious authentication evidence, the incident story will appear here.";
  ui.incidentScore.textContent = "00";
  ui.scoreRing.className = "score-ring score-low";
  ui.scoreRing.style.setProperty("--score", 0);
  ui.identityValue.textContent = "—";
  ui.sourceValue.textContent = "—";
  ui.timeValue.textContent = "—";
  replaceChildren(ui.recommendationList, [element("li", "", "Monitor active authentication telemetry.")]);
  replaceChildren(ui.ruleChips, [element("span", "", "NONE")]);
  ui.sceneCounter.textContent = "SCENE 00 / 00";
}

function renderIncident(incident, index, total) {
  ui.incidentStage.classList.remove("empty-stage");
  ui.actLabel.textContent = incident.act;
  ui.incidentId.textContent = incident.incident_id;
  ui.severityBadge.className = `severity-badge ${severityClass(incident.severity)}`;
  ui.severityBadge.textContent = `${incident.severity} INCIDENT`;
  ui.incidentTitle.textContent = incident.title;
  ui.incidentNarrative.textContent = incident.narrative;
  ui.incidentScore.textContent = String(incident.risk_score).padStart(2, "0");
  ui.scoreRing.className = `score-ring ${scoreClass(incident.severity)}`;
  ui.scoreRing.style.setProperty("--score", incident.risk_score);
  ui.identityValue.textContent = incident.username;
  ui.sourceValue.textContent = incident.source_ip;
  ui.timeValue.textContent = formatTime(incident.started_at);
  replaceChildren(
    ui.recommendationList,
    incident.recommendations.slice(0, 4).map((item) => element("li", "", item))
  );
  replaceChildren(ui.ruleChips, incident.rules.map((rule) => element("span", "", rule)));
  ui.sceneCounter.textContent = `SCENE ${String(index + 1).padStart(2, "0")} / ${String(total).padStart(2, "0")}`;
}

function renderTimeline(scenes, selectedId) {
  ui.timelineCount.textContent = `${scenes.length} scene${scenes.length === 1 ? "" : "s"}`;
  if (!scenes.length) {
    replaceChildren(ui.timeline, [element("li", "timeline-empty", "No incidents recorded yet.")]);
    return;
  }
  const items = [...scenes].reverse().map((incident) => {
    const item = element("li", `timeline-item ${incident.severity.toLowerCase()}${incident.incident_id === selectedId ? " active" : ""}`);
    const score = element("em", "", `RISK ${incident.risk_score}`);
    const title = element("strong", "", incident.title);
    title.appendChild(score);
    item.append(title, element("small", "", `${formatTime(incident.started_at)} · ${incident.username}`));
    item.tabIndex = 0;
    item.setAttribute("role", "button");
    item.addEventListener("click", () => selectIncident(incident.incident_id));
    item.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") selectIncident(incident.incident_id);
    });
    return item;
  });
  replaceChildren(ui.timeline, items);
}

function renderMitre(incidents) {
  const techniques = new Map();
  const tactics = new Set();
  incidents.forEach((incident) => {
    incident.tactics.forEach((tactic) => tactics.add(tactic));
    incident.techniques.forEach((technique) => techniques.set(technique.id, technique));
  });
  ui.tacticCount.textContent = `${tactics.size} tactic${tactics.size === 1 ? "" : "s"}`;
  if (!techniques.size) {
    replaceChildren(ui.mitreGrid, [element("p", "panel-empty", "Technique mappings will appear with correlated incidents.")]);
    return;
  }
  const cards = [...techniques.values()].map((technique) => {
    const card = element("div", "technique-card");
    const copy = element("div");
    copy.append(element("strong", "", technique.name), element("small", "", technique.tactic));
    card.append(element("b", "", technique.id), copy);
    return card;
  });
  replaceChildren(ui.mitreGrid, cards);
}

function renderEvidence(alerts) {
  ui.evidenceCount.textContent = `${alerts.length} signal${alerts.length === 1 ? "" : "s"}`;
  if (!alerts.length) {
    replaceChildren(ui.evidenceLedger, [element("p", "panel-empty", "The evidence ledger is currently empty.")]);
    return;
  }
  const rows = alerts.slice(0, 18).map((alert) => {
    const row = element("div", "evidence-row");
    const copy = element("div");
    copy.append(element("strong", "", alert.rule), element("small", "", `${alert.username} · ${alert.source_ip}`));
    row.append(element("code", "", formatTime(alert.timestamp, false)), copy, element("b", "", `R${alert.risk_score}`));
    return row;
  });
  replaceChildren(ui.evidenceLedger, rows);
}

function selectIncident(incidentId) {
  stopReplay(false);
  selectedIncidentId = incidentId;
  renderStory();
}

function moveScene(direction) {
  const scenes = chronologicalScenes();
  if (!scenes.length) return;
  stopReplay(false);
  let index = scenes.findIndex((scene) => scene.incident_id === selectedIncidentId);
  if (index < 0) index = scenes.length - 1;
  index = Math.max(0, Math.min(scenes.length - 1, index + direction));
  selectedIncidentId = scenes[index].incident_id;
  renderStory();
}

function startReplay() {
  const scenes = chronologicalScenes();
  if (!scenes.length) {
    showToast("There is no incident to replay yet.");
    return;
  }
  if (replayActive) {
    stopReplay(true);
    return;
  }
  replayActive = true;
  replayCursor = 0;
  ui.replayButton.querySelector("span").textContent = "Ⅱ";
  ui.replayButton.lastChild.textContent = " Pause replay";
  renderStory();
  replayTimer = window.setInterval(() => {
    if (replayCursor >= scenes.length - 1) {
      stopReplay(false);
      showToast("Incident replay complete.");
      return;
    }
    replayCursor += 1;
    renderStory();
  }, 2200);
}

function stopReplay(renderAfter = true) {
  replayActive = false;
  if (replayTimer) window.clearInterval(replayTimer);
  replayTimer = null;
  const icon = ui.replayButton.querySelector("span");
  if (icon) icon.textContent = "▶";
  if (ui.replayButton.lastChild) ui.replayButton.lastChild.textContent = " Replay the incident";
  if (renderAfter) renderStory();
}

function exportEvidence() {
  if (!snapshot) return;
  const payload = {
    exported_at: new Date().toISOString(),
    generator: snapshot.product,
    source: snapshot.source,
    posture: postureFor(snapshot.highest_risk).label,
    evidence: snapshot
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `authwatch-evidence-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  showToast("Evidence package exported locally.");
}

function showToast(message) {
  ui.toast.textContent = message;
  ui.toast.classList.add("show");
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => ui.toast.classList.remove("show"), 3200);
}

ui.replayButton.addEventListener("click", startReplay);
ui.exportButton.addEventListener("click", exportEvidence);
ui.previousButton.addEventListener("click", () => moveScene(-1));
ui.nextButton.addEventListener("click", () => moveScene(1));

refresh();
window.setInterval(refresh, 2000);
