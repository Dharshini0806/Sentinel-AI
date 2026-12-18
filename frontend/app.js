const state = {
  snapshot: null,
  privacyReveal: false,
  unmaskCache: {},
  selectedView: "command",
  selectedCaseId: null,
  selectedQueue: "ALL",
  cockpitRightTab: "explainability",
  selectedGraphRingId: null,
  selectedGraphNode: null,
  graphHighlightFilter: "all",
  selectedAgentSpecId: "AGENT_ORCH",
  inspectorTab: "specs",
  liveInvestigationId: null,
  liveSteps: [],
  playbackPct: 100,
  playbackTimer: null,
  graphData: { nodes: [], edges: [] },
};

const BANK_LANES = [
  { id: "BANK_BNB", label: "Bharat National Bank (BNB)", y: 80, color: "#00E5FF" },
  { id: "BANK_STB", label: "Suryodaya Trust Bank (STB)", y: 200, color: "#10B981" },
  { id: "BANK_IMF", label: "IndusMetro FinCorp (IMF)", y: 320, color: "#A855F7" },
  { id: "BANK_DCB", label: "Dakshin Cooperative Bank (DCB)", y: 440, color: "#F59E0B" },
];

const FACTOR_COLORS = {
  velocity_passthrough: "#00E5FF",
  graph_topology: "#10B981",
  identity_collision: "#A855F7",
  threshold_evasion: "#F59E0B",
  agent_consensus: "#F43F5E",
};

function escapeHtml(val) {
  return String(val ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatInr(amount) {
  const n = Number(amount || 0);
  return "₹" + n.toLocaleString("en-IN", { maximumFractionDigits: 0 });
}

function shortToken(tok) {
  if (!tok) return "—";
  return tok.length > 16 ? tok.slice(0, 14) + "…" : tok;
}

function showToast(message) {
  const wrap = document.getElementById("toastContainer");
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

async function apiGet(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function apiPost(url, body = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return res.json();
}

function switchView(viewName) {
  state.selectedView = viewName;
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `view-${viewName}`);
  });
  if (viewName === "graph") {
    loadGraphForRing(state.selectedGraphRingId);
  }
}

async function resolveAccountDisplay(acctToken) {
  if (!state.privacyReveal) return shortToken(acctToken);
  if (!state.unmaskCache[acctToken]) {
    try {
      state.unmaskCache[acctToken] = await apiPost("/api/privacy/unmask", { acct_token: acctToken });
    } catch {
      return shortToken(acctToken);
    }
  }
  const info = state.unmaskCache[acctToken];
  if (info && info.authorized) {
    return `${info.holder_name} (${info.account_masked})`;
  }
  return shortToken(acctToken);
}

function renderTopAndSim() {
  const snap = state.snapshot;
  if (!snap) return;

  const sim = snap.simulator || {};
  const modeText = sim.paused ? "MODE: PAUSED" : `MODE: ${sim.mode || "NORMAL"}`;
  document.getElementById("simModeBadge").textContent = modeText;

  const pulse = document.getElementById("ssePulseDot");
  const pauseBtn = document.getElementById("pauseSimBtn");
  if (sim.paused) {
    pulse.classList.add("paused");
    pauseBtn.innerHTML = '<span class="btn-dot amber"></span>Resume Simulation';
  } else {
    pulse.classList.remove("paused");
    pauseBtn.innerHTML = '<span class="btn-dot slate"></span>Pause Simulation';
  }

  document.getElementById("navCaseCount").textContent = String((snap.cases || []).length);

  const gem = snap.gemini || {};
  const gemBtn = document.getElementById("geminiConfigBtn");
  const gemText = document.getElementById("geminiStatusText");
  if (gem.configured && !gem.invalid_key) {
    gemBtn.classList.remove("missing");
    gemText.textContent = `GEMINI: ${gem.model || "gemini-flash-lite-latest"}`;
  } else {
    gemBtn.classList.add("missing");
    gemText.textContent = gem.invalid_key ? "INVALID GEMINI KEY (UPDATE)" : "CONFIGURE GEMINI KEY";
  }
}

function renderCommandCenter() {
  const snap = state.snapshot;
  if (!snap) return;

  const stats = snap.stats || {};
  document.getElementById("kpiVolume").textContent = formatInr(stats.total_volume_inr);
  document.getElementById("kpiTxCount").textContent = String(stats.total_events || 0);
  document.getElementById("kpiRings").textContent = String(stats.active_rings || 0);
  document.getElementById("kpiMttd").textContent = `${stats.mean_detect_time_sec || 3.4}s`;
  document.getElementById("kpiProtected").textContent = formatInr(stats.funds_protected_inr);

  // Bank Matrix
  const bankMatrix = document.getElementById("bankMatrix");
  bankMatrix.innerHTML = (snap.banks || [])
    .map(
      (b) => `
      <div class="bank-tile">
        <div class="bank-tile-head">
          <span class="bank-code">${escapeHtml(b.short_code)}</span>
          <span class="badge badge-emerald">${escapeHtml(b.status)}</span>
        </div>
        <div class="bank-name">${escapeHtml(b.name)}</div>
        <div class="bank-meta">${b.local_accounts} local vaults · PII Exposed: <strong>0</strong></div>
      </div>`
    )
    .join("");

  // Latest Case Card
  const latestBox = document.getElementById("latestCaseCard");
  const latest = (snap.cases || [])[0];
  if (!latest) {
    latestBox.innerHTML = '<div class="inspector-empty">Waiting for pre-screener trigger… Click an Inject Attack button above.</div>';
  } else {
    latestBox.innerHTML = `
      <div class="latest-case-head">
        <span class="mono-sm cyan">${escapeHtml(latest.case_id)} · ${escapeHtml(latest.typology)}</span>
        <span class="badge badge-crimson">${latest.confidence.final_score}/100</span>
      </div>
      <div style="font-size:12px; color:var(--text-secondary); margin-bottom:8px;">
        Exposure: <strong>${formatInr(latest.total_exposure_inr)}</strong> across ${latest.involved_banks.length} banks
      </div>
      <div style="font-size:12px; color:var(--text-muted);">${escapeHtml((latest.summary || "").slice(0, 155))}…</div>
      <div class="latest-case-actions">
        <button class="mini-btn cyan-outline" data-open-cockpit="${escapeHtml(latest.case_id)}" type="button">Open Cockpit</button>
        <button class="mini-btn emerald-outline" data-open-graph="${escapeHtml(latest.ring_id)}" type="button">View Flow Graph</button>
        <button class="mini-btn slate-outline" data-open-timeline="1" type="button">Agent Timeline</button>
      </div>`;
  }

  renderTransactionsTable();
}

async function renderTransactionsTable() {
  const snap = state.snapshot;
  if (!snap) return;
  const txs = (snap.recent_transactions || []).slice(0, 32);
  const tbody = document.getElementById("liveTxBody");

  const rowsHtml = await Promise.all(
    txs.map(async (tx, idx) => {
      const isAttack = tx.scenario_tag !== "NORMAL";
      const srcLabel = await resolveAccountDisplay(tx.src_acct_token);
      const dstLabel = await resolveAccountDisplay(tx.dst_acct_token);
      const srcBank = tx.src_bank_id.replace("BANK_", "");
      const dstBank = tx.dst_bank_id.replace("BANK_", "");
      return `
        <tr class="${isAttack ? "tx-row-attack" : ""} ${idx === 0 ? "tx-row-new" : ""}">
          <td class="mono-sm">${escapeHtml(shortToken(tx.tx_token))}</td>
          <td><strong>${escapeHtml(srcBank)}</strong> → <strong>${escapeHtml(dstBank)}</strong></td>
          <td><span class="rail-badge rail-${escapeHtml(tx.rail)}">${escapeHtml(tx.rail)}</span></td>
          <td class="tabular"><strong>${formatInr(tx.amount_inr)}</strong></td>
          <td class="mono-sm" style="color:${state.privacyReveal ? "#fcd34d" : "var(--text-secondary)"}">${escapeHtml(srcLabel)} → ${escapeHtml(dstLabel)}</td>
          <td>${isAttack ? `<span class="badge badge-crimson">${escapeHtml(tx.scenario_tag)}</span>` : '<span class="badge badge-emerald">NORMAL</span>'}</td>
        </tr>`;
    })
  );
  tbody.innerHTML = rowsHtml.join("");
}

function getSelectedCase() {
  const cases = state.snapshot?.cases || [];
  if (!cases.length) return null;
  return cases.find((c) => c.case_id === state.selectedCaseId) || cases[0];
}

function renderCaseSelectors() {
  const cases = state.snapshot?.cases || [];
  const cockpitSelect = document.getElementById("cockpitCaseSelect");
  const graphSelect = document.getElementById("graphRingSelect");

  cockpitSelect.innerHTML = cases
    .map((c) => `<option value="${escapeHtml(c.case_id)}">${escapeHtml(c.case_id)} — ${escapeHtml(c.typology)} (${c.confidence.final_score}/100)</option>`)
    .join("");
  if (state.selectedCaseId && cases.some((c) => c.case_id === state.selectedCaseId)) {
    cockpitSelect.value = state.selectedCaseId;
  } else if (cases[0]) {
    state.selectedCaseId = cases[0].case_id;
  }

  const ringOptions = cases.map((c) => ({ ring_id: c.ring_id, label: `${c.ring_id} (${c.typology})` }));
  graphSelect.innerHTML = ringOptions
    .map((r) => `<option value="${escapeHtml(r.ring_id)}">${escapeHtml(r.label)}</option>`)
    .join("") + '<option value="">Recent Consortium Stream</option>';
  if (state.selectedGraphRingId && ringOptions.some((r) => r.ring_id === state.selectedGraphRingId)) {
    graphSelect.value = state.selectedGraphRingId;
  } else if (ringOptions[0] && state.selectedGraphRingId === null) {
    state.selectedGraphRingId = ringOptions[0].ring_id;
    graphSelect.value = state.selectedGraphRingId;
  }
}

function formatTimestampMs(ms) {
  if (!ms) return "—";
  const d = new Date(Number(ms));
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const mmm = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${mmm}`;
}

function statusBadgeClass(status) {
  if (["FREEZE_RECOMMENDED", "CONTAINMENT_ACTIVE", "STR_FILED", "CLOSED"].includes(status)) return "badge-emerald";
  if (["ESCALATED"].includes(status)) return "badge-crimson";
  if (["FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE"].includes(status)) return "badge-cyan";
  return "badge-amber";
}

function renderCockpit() {
  const c = getSelectedCase();
  if (!c) {
    document.getElementById("explainabilityViewPane").innerHTML = '<div class="inspector-empty">No investigation selected yet. Trigger an attack scenario above.</div>';
    document.getElementById("caseAuditTrail").innerHTML = '<div class="inspector-empty">No audit events recorded yet.</div>';
    return;
  }

  const statusBadge = document.getElementById("cockpitStatusBadge");
  statusBadge.textContent = c.status;
  statusBadge.className = "badge " + statusBadgeClass(c.status);

  const queueBadge = document.getElementById("cockpitQueueBadge");
  if (queueBadge) {
    queueBadge.textContent = `QUEUE: ${c.queue || "ACTIVE"}`;
    queueBadge.className = "badge " + (c.queue === "ESCALATED" ? "badge-crimson" : (c.queue === "COMPLETED" ? "badge-emerald" : "badge-cyan"));
  }

  const assignEl = document.getElementById("analystAssignInput");
  const prioEl = document.getElementById("casePrioritySelect");
  const sevEl = document.getElementById("caseSeveritySelect");
  if (assignEl) assignEl.value = c.assigned_analyst || "Unassigned";
  if (prioEl) prioEl.value = c.priority || "P2_HIGH";
  if (sevEl) sevEl.value = c.severity || "HIGH";

  // Confidence Meter Gauge
  const conf = c.confidence;
  const score = conf.final_score;
  const arc = document.getElementById("confidenceArc");
  const offset = 220 * (1 - Math.min(100, Math.max(0, score)) / 100);
  arc.style.strokeDashoffset = String(offset);
  arc.style.stroke = score >= 85 ? "#F43F5E" : score >= 70 ? "#F59E0B" : "#00E5FF";

  document.getElementById("confidenceScoreValue").textContent = score.toFixed(1);
  const tierBadge = document.getElementById("confidenceTierBadge");
  tierBadge.textContent = conf.tier;
  tierBadge.className = "badge " + (score >= 85 ? "badge-crimson" : "badge-amber");

  document.getElementById("confidenceFormulaText").textContent = conf.formula;

  // Stacked breakdown bar
  const stacked = document.getElementById("confidenceStackedBar");
  stacked.innerHTML = conf.factors
    .map((f) => {
      const color = FACTOR_COLORS[f.key] || "#00E5FF";
      return `<div class="stacked-seg" style="width:${f.weighted_points}%; background:${color};" title="${escapeHtml(f.label)}: +${f.weighted_points} pts"></div>`;
    })
    .join("");

  // Factor breakdown list
  const factorsEl = document.getElementById("confidenceFactorsList");
  factorsEl.innerHTML = conf.factors
    .map((f) => {
      const color = FACTOR_COLORS[f.key] || "#00E5FF";
      return `
        <div class="factor-row">
          <div class="factor-top">
            <span>${escapeHtml(f.label)} <span class="mono-sm" style="color:var(--text-muted)">(×${Math.round(f.weight * 100)}%)</span></span>
            <span class="tabular" style="color:${color}">+${f.weighted_points.toFixed(1)} pts <span style="color:var(--text-muted)">(${f.raw_score}/100)</span></span>
          </div>
          <div class="factor-bar-bg">
            <div class="factor-bar-fill" style="width:${f.raw_score}%; background:${color};"></div>
          </div>
          <div class="factor-sub">${escapeHtml(f.evidence_summary)}</div>
        </div>`;
    })
    .join("");

  // Evidence & Bank Hold Matrix
  const evBox = document.getElementById("cockpitEvidenceSummary");
  const holdChips = Object.entries(c.bank_hold_status || {})
    .map(([b, st]) => `<span class="hold-chip"><strong>${escapeHtml(b.replace("BANK_", ""))}</strong>: ${escapeHtml(st)}</span>`)
    .join("");
  evBox.innerHTML = `
    <div style="font-size:12.5px; margin-bottom:8px;">
      <strong>Recommended Action:</strong> <span class="crimson">${escapeHtml(c.recommended_action)}</span>
    </div>
    <div style="font-size:12px; color:var(--text-secondary); margin-bottom:8px;">
      <strong>Exposure:</strong> ${formatInr(c.total_exposure_inr)} · <strong>Suspect Blind Accounts:</strong> ${c.suspect_account_tokens.length} · <strong>Transactions:</strong> ${c.suspect_tx_tokens.length}
    </div>
    <div class="hold-chip-row">${holdChips}</div>`;

  // Immutable Audit Trail
  const audits = c.audit_trail || [];
  const auditCountBadge = document.getElementById("auditCountBadge");
  if (auditCountBadge) auditCountBadge.textContent = `${audits.length} EVENTS`;
  const auditBox = document.getElementById("caseAuditTrail");
  if (auditBox) {
    auditBox.innerHTML = audits.length
      ? audits
          .map(
            (a) => `
        <div class="audit-item">
          <div class="reason-head">
            <strong class="cyan">${escapeHtml(a.action)}</strong>
            <span class="mono-sm" style="color:var(--text-muted);">${escapeHtml(formatTimestampMs(a.timestamp_ms))} · ${escapeHtml(a.actor)}</span>
          </div>
          <div style="color:var(--text-secondary);">Transition: <strong>${escapeHtml(a.from_status)}</strong> → <strong>${escapeHtml(a.to_status)}</strong></div>
          <div style="color:var(--text-muted); margin-top:2px;">${escapeHtml(a.notes || "")}</div>
        </div>`
          )
          .join("")
      : '<div class="inspector-empty">No audit events recorded yet.</div>';
  }

  // Explainability View (Specialist Claims + Separate Decision Orchestrator Synthesis)
  renderExplainabilityView(c);

  const cockpitFeed = document.getElementById("cockpitReasoningFeed");
  const steps = c.timeline_steps || [];
  cockpitFeed.innerHTML = steps
    .map((s, i) => renderTimelineCardHtml(s, i > 0 ? steps[i - 1].confidence_score : null, c.confidence?.final_score, c.status))
    .join("");
}

function renderExplainabilityView(c) {
  const box = document.getElementById("explainabilityViewPane");
  if (!box) return;
  const ds = c.debate_session || {};
  const verdict = ds.orchestrator_verdict || {};
  const collected = verdict.collected_responses || {};
  const specialistEntries = Object.keys(collected).length
    ? Object.values(collected)
    : (ds.submissions || []).filter((s) => s.agent_id !== "AGENT_ORCH");

  const orchSub = verdict.orchestrator_submission || (ds.submissions || []).find((s) => s.agent_id === "AGENT_ORCH");

  if (!specialistEntries.length && !orchSub) {
    const emptyMsg = c.status === "INVESTIGATING"
      ? `Multi-agent swarm is actively investigating ${escapeHtml(c.ring_id)}. Specialist confidence cards and Orchestrator synthesis will stream here live.`
      : (c.summary || "No Gemini specialist debate submissions available for this case.");
    box.innerHTML = `<div class="inspector-empty">${escapeHtml(emptyMsg)}</div>`;
    return;
  }

  const specialistHtml = specialistEntries
    .map((sub) => {
      const evHtml = (sub.evidence || [])
        .map(
          (ev) => `<button class="citation-pill" data-cite-type="${escapeHtml(ev.type || "evidence")}" data-cite-ref="${escapeHtml(ev.ref_id)}" type="button" title="${escapeHtml(ev.value || "")}"><span>${escapeHtml(ev.label || ev.type || "Ref")}:</span><strong>${escapeHtml(shortToken(ev.ref_id))}</strong></button>`
        )
        .join("");
      return `
        <div class="specialist-claim-card">
          <div class="reason-head">
            <span class="reason-agent">${escapeHtml(sub.agent_name || sub.agent_id)}</span>
            <span class="badge badge-violet">Confidence: ${Number(sub.confidence || 0).toFixed(1)} / 100</span>
          </div>
          <div class="card-section-label">Claim</div>
          <div class="reason-title">${escapeHtml(sub.claim)}</div>
          <div class="card-section-label">Reasoning</div>
          <div class="reason-body">${escapeHtml(sub.reasoning)}</div>
          <div class="card-section-label">Evidence</div>
          <div class="citation-row">${evHtml}</div>
        </div>`;
    })
    .join("");

  const orchEvHtml = ((orchSub && orchSub.evidence) || [])
    .map(
      (ev) => `<button class="citation-pill" data-cite-type="${escapeHtml(ev.type || "evidence")}" data-cite-ref="${escapeHtml(ev.ref_id)}" type="button" title="${escapeHtml(ev.value || "")}"><span>${escapeHtml(ev.label || ev.type || "Ref")}:</span><strong>${escapeHtml(shortToken(ev.ref_id))}</strong></button>`
    )
    .join("");

  const orchHtml = orchSub
    ? `
      <div class="orchestrator-synthesis-box">
        <div class="reason-head">
          <span class="reason-agent cyan">Decision Orchestrator Synthesis (Final Consensus)</span>
          <span class="badge badge-emerald">${escapeHtml(verdict.status || ds.status || "CONVERGED")} · ${Number(orchSub.confidence || 0).toFixed(1)}/100</span>
        </div>
        <div class="reason-title" style="margin-top:4px;">${escapeHtml(verdict.winning_claim || orchSub.claim)}</div>
        <div class="mono-sm" style="color:var(--text-secondary); margin-bottom:6px;">
          Mean Specialist Confidence: ${verdict.mean_specialist_confidence ?? "—"} · Spread: ${verdict.confidence_spread ?? "—"}
        </div>
        <div class="card-section-label">Synthesis Reasoning</div>
        <div class="reason-body">${escapeHtml(orchSub.reasoning)}</div>
        <div class="card-section-label">Grounded Evidence</div>
        <div class="citation-row">${orchEvHtml}</div>
      </div>`
    : (c.status === "INVESTIGATING"
      ? `<div class="orchestrator-synthesis-box"><div class="reason-head"><span class="reason-agent cyan">Decision Orchestrator</span><span class="badge badge-amber">INVESTIGATING LIVE</span></div><div class="reason-body">Coordinating specialist agents and resolving counterfactual challenges for ${escapeHtml(c.ring_id)}…</div></div>`
      : "");

  box.innerHTML = `${orchHtml}<div class="card-section-label" style="margin-top:6px;">Specialist Agent Assessments (${specialistEntries.length})</div>${specialistHtml}`;
}

function formatDurationMs(ms) {
  const n = Number(ms || 0);
  if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
  return `${n} ms`;
}

function getAgentGoalForStep(step) {
  if (step.agent_goal) return step.agent_goal;
  const spec = (state.snapshot?.agent_specs || []).find((s) => s.agent_id === step.agent_id);
  return spec ? spec.goal : "Autonomous fraud investigation reasoning";
}

function renderTimelineCardHtml(step, prevConfidence = null, fallbackScore = null, caseStatus = null) {
  const citesHtml = (step.citations || [])
    .map(
      (ct) => `
      <button class="citation-pill" data-cite-type="${escapeHtml(ct.type)}" data-cite-ref="${escapeHtml(ct.ref_id)}" type="button" title="${escapeHtml(ct.value)}">
        <span>${escapeHtml(ct.label)}:</span>
        <strong>${escapeHtml(shortToken(ct.ref_id))}</strong>
      </button>`
    )
    .join("");

  const goalText = getAgentGoalForStep(step);
  const resolvedConf = step.confidence_score != null
    ? step.confidence_score
    : (caseStatus === "OPEN" && fallbackScore != null ? fallbackScore : null);
  const confText = resolvedConf != null
    ? (prevConfidence != null && prevConfidence !== resolvedConf
        ? `${Number(prevConfidence).toFixed(1)} → ${Number(resolvedConf).toFixed(1)} / 100`
        : `${Number(resolvedConf).toFixed(1)} / 100`)
    : (step.step_type === "GEMINI_ERROR" ? "Blocked (API Error)" : "Scoring…");
  const confColor = resolvedConf >= 85 ? "crimson" : (resolvedConf >= 70 ? "amber" : "cyan");
  const timeText = formatDurationMs(step.duration_ms);
  const tsText = formatTimestampMs(step.timestamp_ms);

  const jsonPreview = step.structured_output && Object.keys(step.structured_output).length
    ? `<details class="structured-toggle"><summary>Structured JSON Output</summary><pre class="spec-code">${escapeHtml(JSON.stringify(step.structured_output, null, 2))}</pre></details>`
    : "";

  return `
    <div class="reason-card type-${escapeHtml(step.step_type)}">
      <div class="reason-head">
        <span class="reason-agent">${escapeHtml(step.agent_name)}</span>
        <span class="reason-seq">#${step.seq} · ${escapeHtml(tsText)} · ${escapeHtml(step.step_type)} · ${escapeHtml(step.execution_mode)}</span>
      </div>
      <div class="reason-title">${escapeHtml(step.title)}</div>

      <div class="card-goal-line">
        <span class="card-meta-label" style="display:inline; margin-right:5px;">Goal:</span>${escapeHtml(goalText)}
      </div>

      <div class="card-meta-grid">
        <div class="card-meta-item">
          <span class="card-meta-label">Confidence</span>
          <span class="card-meta-val tabular ${confColor}">${escapeHtml(confText)}</span>
        </div>
        <div class="card-meta-item">
          <span class="card-meta-label">Time Taken</span>
          <span class="card-meta-val tabular emerald">${escapeHtml(timeText)}</span>
        </div>
        <div class="card-meta-item">
          <span class="card-meta-label">Evidence Refs</span>
          <span class="card-meta-val tabular">${(step.citations || []).length} cited</span>
        </div>
      </div>

      <div class="card-section-label">Reasoning</div>
      <div class="reason-body">${escapeHtml(step.reasoning)}</div>
      ${step.tool_used ? `<div class="mono-sm" style="color:var(--text-muted); margin-bottom:6px;">Tool: ${escapeHtml(step.tool_used)} → ${escapeHtml(step.tool_output_summary || "")}</div>` : ""}

      <div class="card-section-label">Evidence</div>
      <div class="citation-row">${citesHtml}</div>
      ${jsonPreview}
    </div>`;
}

const SWARM_ROSTER_ORDER = [
  { id: "AGENT_ID", label: "Identity Agent" },
  { id: "AGENT_TX", label: "Transaction Agent" },
  { id: "AGENT_GRAPH", label: "Graph Agent" },
  { id: "AGENT_RISK", label: "Risk Agent" },
  { id: "AGENT_XAI", label: "Explainability Agent" },
  { id: "AGENT_ORCH", label: "Decision Orchestrator" },
];

function renderAgentTimelinePage() {
  const c = getSelectedCase();
  const useLive = state.liveSteps.length > 0 && (!c || c.investigation_id === state.liveInvestigationId);
  const allSteps = useLive
    ? state.liveSteps
    : ((c && c.timeline_steps && c.timeline_steps.length)
        ? c.timeline_steps
        : (state.snapshot?.timeline_steps || []));

  const invLabel = useLive
    ? `${state.liveInvestigationId} · SSE STREAMING`
    : (c ? `${c.investigation_id} · ${c.typology}` : "SSE LIVE STREAM");
  document.getElementById("timelineInvId").textContent = invLabel;

  // 6-Agent Roster Status Strip
  const activeAgentId = allSteps.length ? allSteps[allSteps.length - 1].agent_id : null;
  const completedSet = new Set(allSteps.map((s) => s.agent_id));
  const rosterEl = document.getElementById("swarmRosterChain");
  if (rosterEl) {
    rosterEl.innerHTML = SWARM_ROSTER_ORDER.map((ag, idx) => {
      const isAct = ag.id === activeAgentId && useLive;
      const isDone = completedSet.has(ag.id) && !isAct;
      const cls = isAct ? "active" : (isDone ? "done" : "");
      return `${idx > 0 ? '<span class="swarm-stage-arrow">↓</span>' : ""}<div class="swarm-stage ${cls}"><span class="swarm-stage-dot"></span><span>${escapeHtml(ag.label)}</span></div>`;
    }).join("");
  }

  // Dynamic Planner Path Ribbon
  const plannerSteps = allSteps.filter((s) => s.step_type === "PLANNER_DECISION");
  const ribbon = document.getElementById("dynamicPathRibbon");
  if (!plannerSteps.length) {
    ribbon.innerHTML = '<span class="inspector-empty">Waiting for planner execution…</span>';
  } else {
    ribbon.innerHTML = plannerSteps
      .map((s, i) => {
        const badge = (s.next_planned_agent || s.agent_id).replace("AGENT_", "");
        return `${i > 0 ? '<span class="path-arrow">→</span>' : ""}<div class="path-node">${escapeHtml(badge)}</div>`;
      })
      .join("");
  }

  // Vertical Connected Chronological Timeline with Confidence Evolution
  const streamEl = document.getElementById("agentTimelineStream");
  if (!allSteps.length) {
    streamEl.innerHTML = '<div class="inspector-empty">Waiting for live SSE agent thought steps… Trigger an attack in the Simulation Control Center above.</div>';
  } else {
    let lastConf = null;
    streamEl.innerHTML = allSteps
      .map((s, idx) => {
        const card = renderTimelineCardHtml(s, lastConf, c?.confidence?.final_score, c?.status);
        const effConf = s.confidence_score != null ? s.confidence_score : (c?.status === "OPEN" ? c?.confidence?.final_score : null);
        if (effConf != null) lastConf = effConf;
        return `${idx > 0 ? '<div class="timeline-step-connector" aria-hidden="true">↓</div>' : ""}${card}`;
      })
      .join("");
  }

  // Agent Spec Inspector
  const specs = state.snapshot?.agent_specs || [];
  const pillsEl = document.getElementById("agentSelectorPills");
  pillsEl.innerHTML = specs
    .map(
      (sp) => `
      <button class="agent-pill-btn ${sp.agent_id === state.selectedAgentSpecId ? "active" : ""}" data-agent-spec="${escapeHtml(sp.agent_id)}" type="button">
        ${escapeHtml(sp.name.replace(" Agent", ""))}
      </button>`
    )
    .join("");

  const activeSpec = specs.find((s) => s.agent_id === state.selectedAgentSpecId) || specs[0];
  const specBox = document.getElementById("agentSpecDetails");
  if (activeSpec) {
    const toolsHtml = (activeSpec.tools || [])
      .map(
        (t) => `
        <div class="tool-item">
          <div class="mono-sm cyan">${escapeHtml(t.name)}</div>
          <div style="font-size:11.5px; color:var(--text-secondary); margin:2px 0;">${escapeHtml(t.description)}</div>
          <div class="mono-sm" style="color:var(--text-muted);">params: ${escapeHtml(JSON.stringify(t.parameters))}</div>
        </div>`
      )
      .join("");
    specBox.innerHTML = `
      <div class="spec-section">
        <div class="spec-label">Role</div>
        <div style="font-size:12.5px; font-weight:600;">${escapeHtml(activeSpec.role)}</div>
      </div>
      <div class="spec-section">
        <div class="spec-label">Goal</div>
        <div style="font-size:12px; color:var(--text-primary); background:var(--bg-elevated); padding:8px 10px; border-radius:6px; border:1px solid var(--border);">${escapeHtml(activeSpec.goal || "")}</div>
      </div>
      <div class="spec-section">
        <div class="spec-label">System Prompt</div>
        <pre class="spec-code">${escapeHtml(activeSpec.system_prompt)}</pre>
      </div>
      <div class="spec-section">
        <div class="spec-label">Input Schema (JSON)</div>
        <pre class="spec-code">${escapeHtml(JSON.stringify(activeSpec.input_schema, null, 2))}</pre>
      </div>
      <div class="spec-section">
        <div class="spec-label">Output Schema (JSON)</div>
        <pre class="spec-code">${escapeHtml(JSON.stringify(activeSpec.output_schema, null, 2))}</pre>
      </div>
      <div class="spec-section">
        <div class="spec-label">Registered Tools (${activeSpec.tools.length})</div>
        ${toolsHtml}
      </div>`;
  }

  renderBlackboardPanel(c);
}

function renderBlackboardPanel(selectedCase) {
  const liveBb = state.snapshot?.active_blackboard;
  const bb = (liveBb && state.liveInvestigationId && liveBb.investigation_id === state.liveInvestigationId)
    ? liveBb
    : ((selectedCase && selectedCase.blackboard && Object.keys(selectedCase.blackboard).length)
      ? selectedCase.blackboard
      : liveBb);
  const box = document.getElementById("blackboardDetails");
  if (!box) return;
  if (!bb) {
    box.innerHTML = '<div class="inspector-empty">No active Investigation Blackboard yet. Configure Gemini API Key and inject an attack scenario.</div>';
    return;
  }

  const msgsHtml = (bb.messages || [])
    .map(
      (m) => `
      <div class="bb-msg">
        <div class="reason-head">
          <span class="mono-sm cyan">${escapeHtml(m.from_agent)} → ${escapeHtml(m.to_agent)}</span>
          <span class="badge badge-violet">${escapeHtml(m.message_type)}</span>
        </div>
        <div style="font-size:11.5px; color:var(--text-secondary);">${escapeHtml(m.summary)}</div>
        <div class="mono-sm" style="color:var(--text-muted); margin-top:4px;">Evidence Refs: ${(m.evidence_references || []).map((r) => escapeHtml(shortToken(r.ref_id))).join(", ")}</div>
      </div>`
    )
    .join("");

  box.innerHTML = `
    <div class="spec-section">
      <div class="spec-label">Blackboard State (${escapeHtml(bb.investigation_id)} · ${escapeHtml(bb.status)})</div>
      <div style="font-size:12px; color:var(--text-secondary);">Completed Agents: <strong>${escapeHtml((bb.completed_agents || []).join(", ") || "None")}</strong></div>
    </div>
    <div class="spec-section">
      <div class="spec-label">Inter-Agent Blackboard Messages (${(bb.messages || []).length})</div>
      <div style="max-height:290px; overflow-y:auto;">${msgsHtml}</div>
    </div>
    <div class="spec-section">
      <div class="spec-label">Structured JSON Agent Outputs</div>
      <pre class="spec-code" style="max-height:220px;">${escapeHtml(JSON.stringify(bb.agent_outputs || {}, null, 2))}</pre>
    </div>`;
}

async function loadGraphForRing(ringId) {
  const url = ringId ? `/api/graph?ring_id=${encodeURIComponent(ringId)}` : "/api/graph";
  try {
    state.graphData = await apiGet(url);
    renderMoneyFlowGraph();
  } catch (err) {
    console.error(err);
  }
}

function renderMoneyFlowGraph() {
  const svg = document.getElementById("moneyFlowSvg");
  const { nodes = [], edges = [], highlights = {} } = state.graphData || {};

  const layerCntEl = document.getElementById("gfLayerCnt");
  const smurfCntEl = document.getElementById("gfSmurfCnt");
  const cycleCntEl = document.getElementById("gfCycleCnt");
  if (layerCntEl) layerCntEl.textContent = String(highlights.layering_edge_count || 0);
  if (smurfCntEl) smurfCntEl.textContent = String(highlights.smurfing_edge_count || 0);
  if (cycleCntEl) cycleCntEl.textContent = String(highlights.circular_edge_count || 0);

  if (!nodes.length) {
    svg.innerHTML = '<text x="500" y="270" text-anchor="middle" fill="#667999" font-size="14">No graph nodes available yet. Inject an attack scenario above.</text>';
    return;
  }

  const filter = state.graphHighlightFilter || "all";
  const visibleCount = Math.max(1, Math.ceil((edges.length * state.playbackPct) / 100));
  const visibleEdges = edges.slice(0, visibleCount);

  // Position nodes inside their Bank Swimlanes (reserving x=14..185 as Bank Title Column)
  const lanePositions = new Map();
  BANK_LANES.forEach((lane) => lanePositions.set(lane.id, []));
  nodes.forEach((n) => {
    const arr = lanePositions.get(n.bank_id) || lanePositions.get("BANK_BNB");
    arr.push(n);
  });

  const roleRank = { ORIGIN_VICTIM_OR_FEEDER: 0, PASS_THROUGH_MULE: 1, INTERMEDIATE_MULE: 1, NORMAL: 1, CASHOUT_CONSOLIDATOR: 2 };
  const roleShortLabel = {
    ORIGIN_VICTIM_OR_FEEDER: "ORIGIN / FEEDER",
    PASS_THROUGH_MULE: "PASS-THROUGH",
    INTERMEDIATE_MULE: "INTERMEDIATE",
    CASHOUT_CONSOLIDATOR: "CONSOLIDATOR",
    NORMAL: "NORMAL",
  };
  const laneStagger = { BANK_BNB: -85, BANK_STB: 85, BANK_IMF: -45, BANK_DCB: 110 };
  const nodeCoords = new Map();
  BANK_LANES.forEach((lane) => {
    const arr = (lanePositions.get(lane.id) || []).sort(
      (a, b) => (roleRank[a.risk_role] ?? 1) - (roleRank[b.risk_role] ?? 1)
    );
    const buckets = { 0: [], 1: [], 2: [] };
    arr.forEach((n) => buckets[roleRank[n.risk_role] ?? 1].push(n));
    const xRanges = { 0: [245, 420], 1: [490, 685], 2: [770, 925] };
    Object.entries(buckets).forEach(([rk, group]) => {
      const [xMin, xMax] = xRanges[rk];
      group.forEach((n, idx) => {
        const t = group.length === 1 ? 0.5 : idx / (group.length - 1);
        const stagger = group.length === 1 ? (laneStagger[lane.id] || 0) : 0;
        const x = Math.max(230, Math.min(930, Math.round(xMin + t * (xMax - xMin) + stagger)));
        const yOffset = group.length > 1 ? (idx % 2 === 0 ? -16 : 16) : 0;
        const y = lane.y + yOffset;
        nodeCoords.set(n.acct_token, { x, y, lane });
      });
    });
  });

  const nodeById = new Map(nodes.map((n) => [n.acct_token, n]));

  let html = `
    <defs>
      <filter id="glowSoft" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="2.8" result="blur"/>
        <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
      <marker id="arrowNormal" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
        <polygon points="0 0, 8 3, 0 6" fill="#00E5FF"/>
      </marker>
      <marker id="arrowLayering" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
        <polygon points="0 0, 8 3, 0 6" fill="#F43F5E"/>
      </marker>
      <marker id="arrowSmurfing" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
        <polygon points="0 0, 8 3, 0 6" fill="#F59E0B"/>
      </marker>
      <marker id="arrowCircular" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
        <polygon points="0 0, 8 3, 0 6" fill="#A855F7"/>
      </marker>
    </defs>`;

  // Swimlanes with left Bank Title Column
  BANK_LANES.forEach((lane) => {
    const shortName = lane.label.split(" (")[0];
    const code = lane.id.replace("BANK_", "");
    html += `
      <rect x="14" y="${lane.y - 48}" width="972" height="96" rx="10" fill="rgba(16,25,43,0.42)" stroke="rgba(27,41,66,0.9)" />
      <rect x="14" y="${lane.y - 48}" width="172" height="96" rx="10" fill="rgba(11,17,30,0.72)" />
      <line x1="186" y1="${lane.y - 48}" x2="186" y2="${lane.y + 48}" stroke="rgba(27,41,66,0.9)" />
      <text x="28" y="${lane.y - 6}" fill="${lane.color}" font-size="12" font-weight="800" letter-spacing="0.08em">${escapeHtml(code)}</text>
      <text x="28" y="${lane.y + 12}" fill="#9FB0CC" font-size="10.5" font-weight="600">${escapeHtml(shortName)}</text>`;
  });

  // Edges with typology highlighting + animated money movement
  visibleEdges.forEach((e, idx) => {
    const p1 = nodeCoords.get(e.src_acct_token);
    const p2 = nodeCoords.get(e.dst_acct_token);
    if (!p1 || !p2) return;

    const srcN = nodeById.get(e.src_acct_token);
    const dstN = nodeById.get(e.dst_acct_token);
    const matchesFilter = filter === "all"
      || (filter === "suspicious" && e.is_suspicious_path)
      || (filter === "layering" && e.is_layering)
      || (filter === "smurfing" && e.is_smurfing)
      || (filter === "circular" && e.is_circular)
      || (filter === "fan" && ((srcN?.fan_in_hub || srcN?.fan_out_hub) || (dstN?.fan_in_hub || dstN?.fan_out_hub)));

    const stroke = e.is_circular
      ? "#A855F7"
      : e.is_smurfing
      ? "#F59E0B"
      : e.is_layering || e.is_suspicious_path
      ? "#F43F5E"
      : "#00E5FF";
    const marker = e.is_circular
      ? "url(#arrowCircular)"
      : e.is_smurfing
      ? "url(#arrowSmurfing)"
      : e.is_layering || e.is_suspicious_path
      ? "url(#arrowLayering)"
      : "url(#arrowNormal)";

    const curveDir = idx % 2 === 0 ? -28 : 26;
    const cx = (p1.x + p2.x) / 2 + (idx % 3 - 1) * 28;
    const cy = (p1.y + p2.y) / 2 + curveDir;
    const d = `M ${p1.x} ${p1.y} Q ${cx} ${cy} ${p2.x} ${p2.y}`;
    const labelT = 0.42 + (idx % 3) * 0.08;
    const omt = 1 - labelT;
    const midX = omt * omt * p1.x + 2 * omt * labelT * cx + labelT * labelT * p2.x;
    const midY = omt * omt * p1.y + 2 * omt * labelT * cy + labelT * labelT * p2.y;

    const opacity = matchesFilter ? (e.is_suspicious_path ? 0.92 : 0.72) : 0.14;
    const width = (e.is_suspicious_path || e.is_circular || e.is_smurfing) ? 2.6 : 1.4;
    const tagPrefix = e.is_circular
      ? "CYCLE · "
      : e.is_smurfing
      ? "SMURF · "
      : e.is_layering
      ? `#${e.hop_index} `
      : "";

    html += `
      <g style="opacity:${opacity}; transition: opacity 0.2s ease;">
        ${e.is_suspicious_path && matchesFilter ? `<path d="${d}" fill="none" stroke="${stroke}" stroke-width="6" stroke-opacity="0.18" filter="url(#glowSoft)" />` : ""}
        <path d="${d}" fill="none" stroke="${stroke}" stroke-width="${width}" class="graph-edge-flow" marker-end="${marker}" />
        <circle r="${e.is_suspicious_path ? 4.2 : 2.8}" fill="${e.is_circular ? "#D8B4FE" : (e.is_smurfing ? "#FCD34D" : (e.is_suspicious_path ? "#FDA4AF" : "#00E5FF"))}">
          <animateMotion dur="${e.is_suspicious_path ? "1.35s" : "2.4s"}" repeatCount="indefinite" path="${d}" />
        </circle>
        <rect x="${midX - 42}" y="${midY - 9}" width="84" height="16" rx="4" fill="#070B14" stroke="${stroke}" stroke-opacity="0.6" />
        <text x="${midX}" y="${midY + 2}" text-anchor="middle" fill="#EEF4FF" font-size="8.5" font-family="monospace">${escapeHtml(tagPrefix + e.rail + " " + formatInr(e.amount_inr))}</text>
      </g>`;
  });

  // Nodes with Fan-In / Fan-Out Hub Halos, Cycle Rings & Degree Badges
  nodes.forEach((n) => {
    const coord = nodeCoords.get(n.acct_token);
    if (!coord) return;
    const fill = n.in_cycle
      ? "#A855F7"
      : n.risk_role === "ORIGIN_VICTIM_OR_FEEDER"
      ? "#F59E0B"
      : n.risk_role === "CASHOUT_CONSOLIDATOR"
      ? "#F43F5E"
      : n.risk_role === "NORMAL"
      ? "#10B981"
      : "#00E5FF";

    const matchesNode = filter === "all"
      || (filter === "suspicious" && n.node_risk_score >= 40)
      || (filter === "fan" && (n.fan_in_hub || n.fan_out_hub))
      || (filter === "layering" && n.is_layering_participant)
      || (filter === "smurfing" && n.is_smurf_participant)
      || (filter === "circular" && n.in_cycle);

    const isSel = state.selectedGraphNode?.acct_token === n.acct_token;
    const label = roleShortLabel[n.risk_role] || "MULE";
    const isHub = n.fan_in_hub || n.fan_out_hub;
    const degBadge = `IN:${n.in_degree} OUT:${n.out_degree}`;

    html += `
      <g class="graph-node" data-acct-token="${escapeHtml(n.acct_token)}" style="opacity:${matchesNode ? 1 : 0.28};">
        ${isHub ? `<circle cx="${coord.x}" cy="${coord.y}" r="25" fill="none" stroke="#F59E0B" stroke-dasharray="4 3" class="hub-halo" />` : ""}
        ${n.in_cycle ? `<circle cx="${coord.x}" cy="${coord.y}" r="28" fill="none" stroke="#A855F7" stroke-width="1.6" stroke-dasharray="3 3" />` : ""}
        <circle cx="${coord.x}" cy="${coord.y}" r="${isSel ? 21 : 17}" fill="rgba(11,17,30,0.96)" stroke="${fill}" stroke-width="${isSel ? 3.5 : 2.2}" ${isSel ? 'filter="url(#glowSoft)"' : ""} />
        <text x="${coord.x}" y="${coord.y + 3}" text-anchor="middle" fill="#EEF4FF" font-size="9" font-family="monospace">${escapeHtml(n.acct_token.slice(-6))}</text>
        ${(isHub || filter === "fan") ? `<rect x="${coord.x - 32}" y="${coord.y - 34}" width="64" height="13" rx="3" fill="#0B111E" stroke="#F59E0B" stroke-opacity="0.7" /><text x="${coord.x}" y="${coord.y - 25}" text-anchor="middle" fill="#FCD34D" font-size="8" font-family="monospace">${escapeHtml(degBadge)}</text>` : ""}
        <text x="${coord.x}" y="${coord.y + 29}" text-anchor="middle" fill="#9FB0CC" font-size="8.5" font-weight="600">${escapeHtml(label)}</text>
      </g>`;
  });

  svg.innerHTML = html;
}

async function selectAndInspectNode(acctToken) {
  const ringId = state.selectedGraphRingId || "";
  const localNode = (state.graphData.nodes || []).find((n) => n.acct_token === acctToken);
  if (localNode) {
    state.selectedGraphNode = localNode;
    renderMoneyFlowGraph();
  }
  const box = document.getElementById("nodeInspectorContent");
  box.innerHTML = '<div class="inspector-empty">Loading 6-dimension node intelligence…</div>';

  try {
    const details = await apiGet(`/api/graph/node?acct_token=${encodeURIComponent(acctToken)}&ring_id=${encodeURIComponent(ringId)}`);
    renderNodeInspector(details);
  } catch (err) {
    console.error(err);
    box.innerHTML = '<div class="inspector-empty">Failed to load node intelligence.</div>';
  }
}

function renderNodeInspector(details) {
  const box = document.getElementById("nodeInspectorContent");
  if (!details || !details.found) {
    box.innerHTML = '<div class="inspector-empty">Node details unavailable.</div>';
    return;
  }

  const r = details.risk || {};
  const b = details.bank || {};
  const c = details.centrality || {};
  const hist = details.history || [];
  const peers = details.connected_suspicious_accounts || [];
  const exp = details.agent_explanation || {};

  const riskBadgeClass = r.node_risk_score >= 75 ? "badge-crimson" : (r.node_risk_score >= 45 ? "badge-amber" : "badge-emerald");
  const flagTags = [
    r.fan_in_hub ? '<span class="badge badge-amber">FAN-IN HUB</span>' : "",
    r.fan_out_hub ? '<span class="badge badge-cyan">FAN-OUT HUB</span>' : "",
    r.in_cycle ? '<span class="badge badge-violet">CIRCULAR LOOP</span>' : "",
    r.device_collision ? '<span class="badge badge-crimson">DEVICE COLLISION</span>' : "",
    r.is_smurf_participant ? '<span class="badge badge-amber">SMURFING</span>' : "",
    r.is_layering_participant ? '<span class="badge badge-crimson">LAYERING</span>' : "",
  ].filter(Boolean).join(" ");

  const peersHtml = peers.length
    ? peers.map((p) => `
      <button class="peer-chip" data-inspect-peer="${escapeHtml(p.acct_token)}" type="button">
        <span>
          <strong class="mono-sm ${p.suspicious ? "crimson" : "cyan"}">${escapeHtml(shortToken(p.acct_token))}</strong>
          <span style="color:var(--text-muted); margin-left:4px;">(${escapeHtml(p.bank_id.replace("BANK_", ""))}) · ${escapeHtml(p.direction)}</span>
        </span>
        <span class="tabular"><strong>${formatInr(p.total_amount_inr)}</strong></span>
      </button>`).join("")
    : '<div style="font-size:11.5px; color:var(--text-muted);">No connected accounts in slice.</div>';

  const histHtml = hist.length
    ? `<table class="tx-table" style="font-size:11px;">
        <thead><tr><th>Dir</th><th>Rail</th><th>Amount</th><th>Tx Token</th></tr></thead>
        <tbody>
          ${hist.slice(0, 8).map((tx) => {
            const dir = tx.src_acct_token === details.acct_token ? "OUT" : "IN";
            return `<tr>
              <td><span class="badge ${dir === "OUT" ? "badge-crimson" : "badge-emerald"}">${dir}</span></td>
              <td>${escapeHtml(tx.rail)}</td>
              <td class="tabular">${formatInr(tx.amount_inr)}</td>
              <td class="mono-sm">${escapeHtml(shortToken(tx.tx_token))}</td>
            </tr>`;
          }).join("")}
        </tbody>
      </table>`
    : '<div style="font-size:11.5px; color:var(--text-muted);">No history recorded.</div>';

  const expHtml = exp.steps && exp.steps.length
    ? exp.steps.map((st) => `
        <div style="margin-bottom:6px; padding-bottom:6px; border-bottom:1px solid var(--border);">
          <div class="mono-sm cyan">${escapeHtml(st.agent_name)}</div>
          <div style="font-size:11.5px; color:var(--text-secondary);">${escapeHtml(st.reasoning)}</div>
        </div>`).join("")
    : `<div style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(exp.summary || "No Gemini investigation run on this node yet.")}</div>`;

  box.innerHTML = `
    <div class="node-section">
      <div class="node-section-title">
        <span>1. Risk Profile</span>
        <span class="badge ${riskBadgeClass}">${r.node_risk_score} / 100</span>
      </div>
      <div class="inspector-kv" style="margin-bottom:6px;">
        <div class="inspector-k">Blind Token</div><div class="inspector-v mono-sm cyan">${escapeHtml(details.acct_token)}</div>
        <div class="inspector-k">Role</div><div class="inspector-v">${escapeHtml(r.risk_role)}</div>
        <div class="inspector-k">Pass-Through</div><div class="inspector-v tabular">${r.pass_through_pct}%</div>
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:5px;">${flagTags || '<span class="badge badge-emerald">LOW SIGNAL</span>'}</div>
    </div>

    <div class="node-section">
      <div class="node-section-title">
        <span>2. Bank &amp; Sovereign KYC</span>
        <span class="badge badge-cyan">${escapeHtml(b.short_code)}</span>
      </div>
      <div class="inspector-kv" style="margin-bottom:8px;">
        <div class="inspector-k">Institution</div><div class="inspector-v">${escapeHtml(b.bank_name)} (${escapeHtml(b.region)})</div>
        <div class="inspector-k">KYC / Age</div><div class="inspector-v">${escapeHtml(b.kyc_tier)} · ${b.account_age_days}d (dormant ${b.dormant_days}d)</div>
        <div class="inspector-k">Device Token</div><div class="inspector-v mono-sm">${escapeHtml(shortToken(b.device_token || "N/A"))}</div>
      </div>
      <div style="display:flex; gap:6px; flex-wrap:wrap;">
        <button id="btnUnmaskOwnBank" class="mini-btn amber-outline" type="button">Authorized Bank Unmask</button>
        <button id="btnTestCrossBankIsolation" class="mini-btn cyan-outline" type="button">Test Other Bank Access</button>
      </div>
      <div id="nodeUnmaskResult"></div>
    </div>

    <div class="node-section">
      <div class="node-section-title">
        <span>3. Centrality &amp; Flow Metrics</span>
        <span class="mono-sm" style="color:var(--text-secondary);">${c.centrality_rank ? `Rank #${c.centrality_rank}/${c.total_nodes}` : "Subgraph"}</span>
      </div>
      <div class="inspector-kv" style="margin-bottom:0;">
        <div class="inspector-k">Betweenness</div><div class="inspector-v tabular cyan">${c.betweenness_centrality}</div>
        <div class="inspector-k">Fan-In / Out</div><div class="inspector-v tabular">${c.in_degree} in / ${c.out_degree} out (deg ${c.total_degree})</div>
        <div class="inspector-k">In / Out Vol</div><div class="inspector-v tabular">${formatInr(c.in_volume_inr)} / ${formatInr(c.out_volume_inr)}</div>
      </div>
    </div>

    <div class="node-section">
      <div class="node-section-title">
        <span>4. Connected Suspicious Accounts (${peers.length})</span>
      </div>
      ${peersHtml}
    </div>

    <div class="node-section">
      <div class="node-section-title">
        <span>5. Transaction History (${hist.length})</span>
      </div>
      <div style="max-height:170px; overflow-y:auto;">${histHtml}</div>
    </div>

    <div class="node-section">
      <div class="node-section-title">
        <span>6. Agent Explanation</span>
        <span class="badge ${exp.available ? "badge-emerald" : "badge-amber"}">${escapeHtml(exp.status || "INFO")}</span>
      </div>
      ${expHtml}
    </div>`;

  document.getElementById("btnUnmaskOwnBank").onclick = async () => {
    const res = await apiPost("/api/privacy/unmask", {
      acct_token: details.acct_token,
      requesting_bank_id: b.bank_id,
    });
    renderUnmaskResult(res);
  };
  document.getElementById("btnTestCrossBankIsolation").onclick = async () => {
    const otherBank = b.bank_id === "BANK_BNB" ? "BANK_STB" : "BANK_BNB";
    const res = await apiPost("/api/privacy/unmask", {
      acct_token: details.acct_token,
      requesting_bank_id: otherBank,
    });
    renderUnmaskResult(res);
  };
}

function renderUnmaskResult(res) {
  const el = document.getElementById("nodeUnmaskResult");
  if (!el) return;
  if (res.authorized) {
    el.innerHTML = `
      <div class="unmask-box">
        <div class="mono-sm amber" style="margin-bottom:4px;">LOCAL VAULT UNMASKED (${escapeHtml(res.bank_name)})</div>
        <div style="font-size:12px;"><strong>Holder:</strong> ${escapeHtml(res.holder_name)}</div>
        <div style="font-size:12px;"><strong>Acct / IFSC:</strong> ${escapeHtml(res.account_masked)} · ${escapeHtml(res.ifsc)}</div>
        <div style="font-size:12px;"><strong>VPA / PAN:</strong> ${escapeHtml(res.upi_vpa)} · ${escapeHtml(res.pan_masked)}</div>
      </div>`;
  } else {
    el.innerHTML = `
      <div class="unmask-box" style="border-color:rgba(244,63,94,0.45); background:rgba(244,63,94,0.08);">
        <div class="mono-sm crimson">ACCESS DENIED (ZERO-PII BOUNDARY)</div>
        <div style="font-size:12px; margin-top:3px;">${escapeHtml(res.reason)}</div>
      </div>`;
  }
}

function renderCasesAndStr() {
  const allCases = state.snapshot?.cases || [];
  const qCounts = {
    ALL: allCases.length,
    ACTIVE: allCases.filter((c) => (c.queue || "ACTIVE") === "ACTIVE").length,
    ESCALATED: allCases.filter((c) => c.queue === "ESCALATED").length,
    COMPLETED: allCases.filter((c) => c.queue === "COMPLETED").length,
    DISMISSED: allCases.filter((c) => c.queue === "DISMISSED").length,
  };
  const setTxt = (id, v) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(v);
  };
  setTxt("qCntAll", qCounts.ALL);
  setTxt("qCntActive", qCounts.ACTIVE);
  setTxt("qCntEscalated", qCounts.ESCALATED);
  setTxt("qCntCompleted", qCounts.COMPLETED);
  setTxt("qCntDismissed", qCounts.DISMISSED);

  const cases = state.selectedQueue === "ALL"
    ? allCases
    : allCases.filter((c) => (c.queue || "ACTIVE") === state.selectedQueue);

  const tableWrap = document.getElementById("casesTableContainer");
  if (!cases.length) {
    tableWrap.innerHTML = `<div class="inspector-empty">No investigations in ${escapeHtml(state.selectedQueue)} queue.</div>`;
    if (!allCases.length) {
      document.getElementById("strReportPreview").innerHTML = "";
    }
    return;
  }

  tableWrap.innerHTML = `
    <table class="tx-table">
      <thead>
        <tr><th>Case ID</th><th>Typology</th><th>Priority</th><th>Analyst</th><th>Score</th><th>Status</th><th>Updated</th><th></th></tr>
      </thead>
      <tbody>
        ${cases
          .map(
            (c) => `
          <tr>
            <td class="mono-sm cyan">${escapeHtml(c.case_id)}</td>
            <td>${escapeHtml(c.typology)}</td>
            <td class="mono-sm">${escapeHtml(c.priority || "P2_HIGH")}</td>
            <td>${escapeHtml(c.assigned_analyst || "Unassigned")}</td>
            <td class="tabular"><strong>${c.confidence.final_score}</strong></td>
            <td><span class="badge ${statusBadgeClass(c.status)}">${escapeHtml(c.status)}</span></td>
            <td class="mono-sm">${escapeHtml(formatTimestampMs(c.updated_at_ms))}</td>
            <td>
              <button class="mini-btn cyan-outline" data-select-str="${escapeHtml(c.case_id)}" type="button">Inspect</button>
              <button class="mini-btn emerald-outline" data-open-cockpit="${escapeHtml(c.case_id)}" type="button">Cockpit</button>
            </td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>`;

  const active = getSelectedCase();
  const strBox = document.getElementById("strReportPreview");
  if (!active || !active.str_report || !active.str_report.report_id) {
    const strMsg = active?.status === "INVESTIGATING"
      ? `Investigation in progress for ${escapeHtml(active.case_id)} (${escapeHtml(active.ring_id)}). FIU-IND STR will be generated automatically once Decision Orchestrator finalizes.`
      : `No FIU-IND STR generated for ${escapeHtml(active?.case_id || "this case")} (${escapeHtml(active?.status || "PENDING")}). Select a completed case from the table to inspect or export its STR.`;
    strBox.innerHTML = `<div class="inspector-empty">${strMsg}</div>`;
    return;
  }
  const r = active.str_report;
  strBox.innerHTML = `
    <div class="str-block">
      <h4>${escapeHtml(r.report_id)} · ${escapeHtml(r.regulatory_framework)}</h4>
      <div style="font-size:12px; color:var(--text-secondary);">Generated: ${escapeHtml(r.generated_at_utc)} · Privacy: ${escapeHtml(r.privacy_mode)}</div>
    </div>
    <div class="str-block">
      <h4>Reporting Consortium &amp; Exposure</h4>
      <div style="font-size:12.5px;">${escapeHtml((r.reporting_consortium || []).join(", "))}</div>
      <div style="font-size:12.5px; margin-top:4px;">Primary Exposure: <strong>${formatInr(r.total_exposure_inr)}</strong> · Confidence: <strong>${r.confidence_score}/100 (${escapeHtml(r.confidence_tier)})</strong></div>
      <div class="mono-sm" style="color:var(--cyan); margin-top:4px;">${escapeHtml(r.confidence_formula)}</div>
    </div>
    <div class="str-block">
      <h4>Ground of Suspicion Narrative</h4>
      <p style="font-size:12.5px; color:var(--text-primary);">${escapeHtml(r.ground_of_suspicion_narrative)}</p>
    </div>
    <div class="str-block">
      <h4>Recommended Consortium Action</h4>
      <span class="badge badge-crimson">${escapeHtml(r.recommended_consortium_action)}</span>
    </div>
    <div class="str-block">
      <h4>Chronological Transaction Annex (${(r.transaction_annex || []).length} Hops)</h4>
      <table class="tx-table">
        <thead><tr><th>#</th><th>Tx Token</th><th>From → To</th><th>Rail</th><th>Amount</th></tr></thead>
        <tbody>
          ${(r.transaction_annex || [])
            .map(
              (a) => `
            <tr>
              <td>${a.seq}</td>
              <td class="mono-sm">${escapeHtml(shortToken(a.tx_token))}</td>
              <td class="mono-sm">${escapeHtml(a.src_bank.replace("BANK_", ""))} → ${escapeHtml(a.dst_bank.replace("BANK_", ""))}</td>
              <td>${escapeHtml(a.rail)}</td>
              <td class="tabular">${formatInr(a.amount_inr)}</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>
    </div>`;
}

function renderAll() {
  renderTopAndSim();
  renderCaseSelectors();
  renderCommandCenter();
  renderCockpit();
  renderAgentTimelinePage();
  renderCasesAndStr();
  if (state.selectedView === "graph") {
    renderMoneyFlowGraph();
  }
}

function wireEvents() {
  // Navigation tabs
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  // Simulation Control Center 6 buttons
  document.querySelectorAll(".sim-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.sim;
      if (action === "normal") {
        await apiPost("/api/sim/normal");
        showToast("Resumed Normal Banking Traffic");
      } else if (action === "pause") {
        const st = await apiPost("/api/sim/pause");
        showToast(st.paused ? "Simulation Paused" : "Simulation Resumed");
      } else if (action === "replay") {
        const res = await apiPost("/api/sim/replay");
        state.selectedGraphRingId = res.ring_id;
        showToast(`Replaying ${res.attack_type} (${res.ring_id}) — Watch Agent Timeline!`);
      } else {
        const res = await apiPost("/api/sim/attack", { attack_type: action });
        state.selectedGraphRingId = res.ring_id;
        showToast(`Injected ${action} (${res.ring_id}) — Swarm Investigating!`);
      }
    });
  });

  // Privacy Lens Toggle
  const privBtn = document.getElementById("privacyToggleBtn");
  privBtn.addEventListener("click", () => {
    state.privacyReveal = !state.privacyReveal;
    privBtn.classList.toggle("revealed", state.privacyReveal);
    document.getElementById("privacyToggleText").textContent = state.privacyReveal
      ? "Authorized Bank Compliance Reveal"
      : "Zero-PII Blind Tokens";
    renderTransactionsTable();
    showToast(
      state.privacyReveal
        ? "Authorized Bank Compliance Reveal enabled for local records"
        : "Switched back to Zero-PII Consortium Blind Tokens"
    );
  });

  // Case selector & 5+ Analyst Action buttons + Metadata updates
  document.getElementById("cockpitCaseSelect").addEventListener("change", (e) => {
    state.selectedCaseId = e.target.value;
    renderCockpit();
    renderAgentTimelinePage();
    renderCasesAndStr();
  });

  document.querySelectorAll("[data-case-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const c = getSelectedCase();
      if (!c) return;
      const action = btn.dataset.caseAction;
      const notes = (document.getElementById("actionNotesInput")?.value || "").trim();
      const actor = (document.getElementById("analystAssignInput")?.value || "").trim() || "Fraud Analyst";
      await apiPost(`/api/cases/${encodeURIComponent(c.case_id)}/action`, {
        action,
        actor,
        notes,
      });
      if (document.getElementById("actionNotesInput")) {
        document.getElementById("actionNotesInput").value = "";
      }
      showToast(`${c.case_id}: ${action.replaceAll("_", " ")} recorded in audit trail`);
    });
  });

  document.getElementById("btnSaveCaseMeta").addEventListener("click", async () => {
    const c = getSelectedCase();
    if (!c) return;
    const assigned_analyst = (document.getElementById("analystAssignInput")?.value || "").trim() || "Unassigned";
    const priority = document.getElementById("casePrioritySelect")?.value || "P2_HIGH";
    const severity = document.getElementById("caseSeveritySelect")?.value || "HIGH";
    const notes = (document.getElementById("actionNotesInput")?.value || "").trim();
    await apiPost(`/api/cases/${encodeURIComponent(c.case_id)}/action`, {
      action: "UPDATE_METADATA",
      actor: assigned_analyst !== "Unassigned" ? assigned_analyst : "Fraud Ops Lead",
      assigned_analyst,
      priority,
      severity,
      notes: notes || `Assigned to ${assigned_analyst} (${priority}, ${severity})`,
    });
    showToast(`Updated ${c.case_id} assignment & priority`);
  });

  // Cockpit Right Pane Tabs (Explainability View vs Step Log)
  document.getElementById("tabExplainability").addEventListener("click", () => {
    state.cockpitRightTab = "explainability";
    document.getElementById("tabExplainability").classList.add("active");
    document.getElementById("tabReasoningLog").classList.remove("active");
    document.getElementById("explainabilityViewPane").style.display = "flex";
    document.getElementById("cockpitReasoningFeed").style.display = "none";
  });
  document.getElementById("tabReasoningLog").addEventListener("click", () => {
    state.cockpitRightTab = "steps";
    document.getElementById("tabReasoningLog").classList.add("active");
    document.getElementById("tabExplainability").classList.remove("active");
    document.getElementById("explainabilityViewPane").style.display = "none";
    document.getElementById("cockpitReasoningFeed").style.display = "flex";
  });

  document.getElementById("jumpToTimelineBtn").addEventListener("click", () => switchView("timeline"));

  // Inspector mode switch (Agent Specs vs Shared Blackboard)
  document.getElementById("tabSpecInspector").addEventListener("click", () => {
    state.inspectorTab = "specs";
    document.getElementById("tabSpecInspector").classList.add("active");
    document.getElementById("tabBlackboard").classList.remove("active");
    document.getElementById("specInspectorPane").style.display = "block";
    document.getElementById("blackboardPane").style.display = "none";
  });
  document.getElementById("tabBlackboard").addEventListener("click", () => {
    state.inspectorTab = "blackboard";
    document.getElementById("tabBlackboard").classList.add("active");
    document.getElementById("tabSpecInspector").classList.remove("active");
    document.getElementById("specInspectorPane").style.display = "none";
    document.getElementById("blackboardPane").style.display = "block";
  });

  // Gemini Configuration Modal
  const modal = document.getElementById("geminiModal");
  document.getElementById("geminiConfigBtn").addEventListener("click", () => {
    modal.style.display = "flex";
  });
  document.getElementById("closeGeminiModal").addEventListener("click", () => {
    modal.style.display = "none";
  });
  document.getElementById("saveGeminiConfigBtn").addEventListener("click", async () => {
    const apiKey = document.getElementById("geminiKeyInput").value.trim();
    const model = document.getElementById("geminiModelInput").value;
    if (!apiKey) {
      showToast("Please enter a valid Gemini API key");
      return;
    }
    const res = await apiPost("/api/config/gemini", { api_key: apiKey, model });
    if (state.snapshot) {
      state.snapshot.gemini = res;
      renderTopAndSim();
    }
    modal.style.display = "none";
    showToast(`Gemini Engine activated (${res.model})`);
  });

  // Graph toolbar
  document.getElementById("graphRingSelect").addEventListener("change", (e) => {
    state.selectedGraphRingId = e.target.value;
    loadGraphForRing(state.selectedGraphRingId);
  });

  const slider = document.getElementById("graphTimeSlider");
  slider.addEventListener("input", () => {
    state.playbackPct = Number(slider.value);
    document.getElementById("graphTimeLabel").textContent = `${state.playbackPct}%`;
    renderMoneyFlowGraph();
  });

  document.getElementById("graphPlayBtn").addEventListener("click", () => {
    if (state.playbackTimer) clearInterval(state.playbackTimer);
    state.playbackPct = 10;
    slider.value = "10";
    document.getElementById("graphTimeLabel").textContent = "10%";
    renderMoneyFlowGraph();
    state.playbackTimer = setInterval(() => {
      state.playbackPct += 15;
      if (state.playbackPct >= 100) {
        state.playbackPct = 100;
        clearInterval(state.playbackTimer);
      }
      slider.value = String(state.playbackPct);
      document.getElementById("graphTimeLabel").textContent = `${state.playbackPct}%`;
      renderMoneyFlowGraph();
    }, 350);
  });

  // Delegated clicks for graph nodes, highlight filters, peer chips, citations, agent spec pills, and case quick-links
  document.body.addEventListener("click", (e) => {
    const qBtn = e.target.closest("[data-queue]");
    if (qBtn) {
      state.selectedQueue = qBtn.dataset.queue;
      document.querySelectorAll("[data-queue]").forEach((b) => b.classList.toggle("active", b === qBtn));
      renderCasesAndStr();
      return;
    }

    const gFilterBtn = e.target.closest("[data-gfilter]");
    if (gFilterBtn) {
      state.graphHighlightFilter = gFilterBtn.dataset.gfilter;
      document.querySelectorAll("[data-gfilter]").forEach((b) => b.classList.toggle("active", b === gFilterBtn));
      renderMoneyFlowGraph();
      return;
    }

    const peerBtn = e.target.closest("[data-inspect-peer]");
    if (peerBtn) {
      selectAndInspectNode(peerBtn.dataset.inspectPeer);
      return;
    }

    const nodeEl = e.target.closest(".graph-node");
    if (nodeEl) {
      selectAndInspectNode(nodeEl.dataset.acctToken);
      return;
    }

    const specBtn = e.target.closest("[data-agent-spec]");
    if (specBtn) {
      state.selectedAgentSpecId = specBtn.dataset.agentSpec;
      renderAgentTimelinePage();
      return;
    }

    const citeBtn = e.target.closest(".citation-pill");
    if (citeBtn) {
      showToast(`Grounded Evidence [${citeBtn.dataset.citeType}]: ${citeBtn.dataset.citeRef} — ${citeBtn.title}`);
      return;
    }

    const openCockpit = e.target.closest("[data-open-cockpit]");
    if (openCockpit) {
      state.selectedCaseId = openCockpit.dataset.openCockpit;
      const selC = getSelectedCase();
      if (selC?.ring_id) state.selectedGraphRingId = selC.ring_id;
      renderAll();
      switchView("cockpit");
      return;
    }

    const openGraph = e.target.closest("[data-open-graph]");
    if (openGraph) {
      state.selectedGraphRingId = openGraph.dataset.openGraph;
      switchView("graph");
      return;
    }

    if (e.target.closest("[data-open-timeline]")) {
      switchView("timeline");
      return;
    }

    const selStr = e.target.closest("[data-select-str]");
    if (selStr) {
      state.selectedCaseId = selStr.dataset.selectStr;
      renderCasesAndStr();
    }
  });

  // STR Exports
  document.getElementById("exportStrJsonBtn").addEventListener("click", () => {
    const c = getSelectedCase();
    if (!c || !c.str_report || !c.str_report.report_id) {
      showToast("No FIU-IND STR available yet for this case");
      return;
    }
    downloadFile(`${c.str_report.report_id}.json`, JSON.stringify(c.str_report, null, 2), "application/json");
  });

  document.getElementById("exportStrMdBtn").addEventListener("click", () => {
    const c = getSelectedCase();
    if (!c || !c.str_report || !c.str_report.report_id) {
      showToast("No FIU-IND STR available yet for this case");
      return;
    }
    const r = c.str_report;
    const md = [
      `# ${r.report_id} — FIU-IND Suspicious Transaction Report`,
      `**Framework:** ${r.regulatory_framework}`,
      `**Privacy Mode:** ${r.privacy_mode}`,
      `**Typology:** ${r.suspicion_category}`,
      `**Confidence:** ${r.confidence_score}/100 (${r.confidence_tier})`,
      `**Formula:** \`${r.confidence_formula}\``,
      `**Exposure:** ${formatInr(r.total_exposure_inr)}`,
      `\n## Ground of Suspicion\n${r.ground_of_suspicion_narrative}`,
      `\n## Recommended Action\n${r.recommended_consortium_action}`,
    ].join("\n\n");
    downloadFile(`${r.report_id}.md`, md, "text/markdown");
  });

  document.getElementById("printStrBtn").addEventListener("click", () => window.print());
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function pushLiveTimelineEvent(step) {
  if (!state.snapshot) return;
  state.snapshot.timeline_steps.push(step);
  if (state.liveInvestigationId !== step.investigation_id) {
    state.liveInvestigationId = step.investigation_id;
    state.liveSteps = [step];
  } else {
    state.liveSteps.push(step);
  }
  const matchingCase = (state.snapshot.cases || []).find((c) => c.investigation_id === step.investigation_id);
  if (matchingCase) {
    matchingCase.timeline_steps.push(step);
  }
  if (state.selectedView === "timeline") {
    renderAgentTimelinePage();
    const streamEl = document.getElementById("agentTimelineStream");
    if (streamEl) streamEl.scrollTop = streamEl.scrollHeight;
  } else if (state.selectedView === "cockpit") {
    renderCockpit();
  }
}

let sseConnectedOnce = false;

function connectSse() {
  const es = new EventSource("/api/stream");
  es.addEventListener("sim_status", (e) => {
    if (!state.snapshot) return;
    state.snapshot.simulator = JSON.parse(e.data);
    renderTopAndSim();
  });

  es.addEventListener("attack_injected", (e) => {
    if (!state.snapshot) return;
    const ev = JSON.parse(e.data);
    state.selectedGraphRingId = ev.ring_id;

    if (state.selectedView === "graph") {
      loadGraphForRing(ev.ring_id);
    }
    // Safety-net sync in case SSE misses investigation_started during network hiccups
    setTimeout(async () => {
      const hasCase = (state.snapshot?.cases || []).some((c) => c.ring_id === ev.ring_id);
      if (!hasCase) {
        try {
          state.snapshot = await apiGet("/api/state");
          const created = (state.snapshot.cases || []).find((c) => c.ring_id === ev.ring_id);
          if (created) {
            state.selectedCaseId = created.case_id;
            state.selectedGraphRingId = created.ring_id;
          }
          renderAll();
        } catch {
          // ignore transient fetch errors
        }
      }
    }, 2600);
    pushLiveTimelineEvent({
      step_id: `ATK-${ev.ring_id}`,
      investigation_id: ev.ring_id,
      seq: 0,
      timestamp_ms: ev.timestamp_ms || Date.now(),
      step_type: "ATTACK_INJECTED",
      agent_id: "SIMULATOR",
      agent_name: "Consortium Attack Injector",
      agent_goal: "Inject adversarial cross-bank mule topology into live consortium rails.",
      title: `Attack Injected → ${ev.attack_type} (${ev.ring_id})`,
      reasoning: `Streamed ${ev.attack_type} scenario across sovereign bank nodes; pre-screener monitoring incoming hops.`,
      citations: [{ type: "graph_metric", ref_id: ev.ring_id, label: "Ring ID", value: ev.attack_type }],
      confidence_score: null,
      duration_ms: 0,
      execution_mode: "SSE_STREAM",
    });
  });

  es.addEventListener("investigation_started", (e) => {
    if (!state.snapshot) return;
    const ev = JSON.parse(e.data);
    const banks = ev.involved_banks || [];
    const conf = ev.confidence || {
      final_score: 0.0,
      tier: "LOW",
      formula: "Gemini 6-agent investigation in progress…",
      factors: [],
    };
    const tier = conf.tier || "ELEVATED";
    const priority = tier === "CRITICAL" ? "P1_CRITICAL" : (tier === "HIGH" ? "P2_HIGH" : "P3_MEDIUM");
    const existing = (state.snapshot.cases || []).find((c) => c.case_id === ev.case_id);
    if (!existing) {
      const bankHolds = {};
      banks.forEach((b) => { bankHolds[b] = "INVESTIGATING"; });
      state.snapshot.cases.unshift({
        case_id: ev.case_id,
        investigation_id: ev.investigation_id,
        ring_id: ev.ring_id,
        typology: ev.typology || `${ev.scenario_tag || "ANOMALY"}_INVESTIGATING`,
        status: "INVESTIGATING",
        queue: "ACTIVE",
        assigned_analyst: "Unassigned",
        priority,
        severity: tier,
        recommended_action: ev.recommended_action || "SWARM_INVESTIGATING",
        confidence: conf,
        total_exposure_inr: Number(ev.total_exposure_inr || 0),
        involved_banks: banks,
        suspect_account_tokens: ev.suspect_account_tokens || [],
        suspect_tx_tokens: ev.suspect_tx_tokens || [],
        bank_hold_status: bankHolds,
        created_at_ms: ev.timestamp_ms || Date.now(),
        updated_at_ms: ev.timestamp_ms || Date.now(),
        summary: ev.summary || `Gemini multi-agent swarm investigating ${ev.dominant_signal} across ${banks.length || 4} banks…`,
        timeline_steps: [],
        blackboard: {},
        debate_session: { submissions: [], orchestrator_verdict: { collected_responses: {} } },
        str_report: ev.str_report || {},
        audit_trail: [],
      });
      state.selectedCaseId = ev.case_id;
      state.selectedGraphRingId = ev.ring_id;
      state.snapshot.stats.active_rings = state.snapshot.cases.filter(
        (c) => !["FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE", "GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR"].includes(c.status)
      ).length;
      state.snapshot.stats.funds_protected_inr = state.snapshot.cases
        .filter((c) => !["FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE", "GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR"].includes(c.status))
        .reduce((acc, c) => acc + c.total_exposure_inr, 0);
      renderAll();
      if (state.selectedView === "graph") {
        loadGraphForRing(ev.ring_id);
      }
      showToast(`Case ${ev.case_id} created (${conf.final_score}/100) — Gemini Swarm Investigating ${ev.ring_id}`);
    }
    pushLiveTimelineEvent({
      step_id: `START-${ev.investigation_id}`,
      investigation_id: ev.investigation_id,
      seq: 0,
      timestamp_ms: ev.timestamp_ms || Date.now(),
      step_type: "INVESTIGATION_STARTED",
      agent_id: "PRE_SCREENER",
      agent_name: "Graph Pre-Screener",
      agent_goal: "Trigger multi-agent swarm on anomalous cross-bank signal.",
      title: `Investigation Started → ${ev.dominant_signal}`,
      reasoning: `Triggered ${ev.investigation_id} (${ev.case_id}) for ${ev.ring_id} on dominant signal ${ev.dominant_signal}.`,
      citations: [{ type: "tx_token", ref_id: ev.trigger_tx_token, label: "Trigger Tx", value: ev.ring_id }],
      confidence_score: conf.final_score ?? null,
      duration_ms: 0,
      execution_mode: "SSE_STREAM",
    });
  });

  es.addEventListener("gemini_status", (e) => {
    if (!state.snapshot) return;
    state.snapshot.gemini = JSON.parse(e.data);
    renderTopAndSim();
  });

  es.addEventListener("blackboard_updated", (e) => {
    if (!state.snapshot) return;
    state.snapshot.active_blackboard = JSON.parse(e.data);
    renderBlackboardPanel(getSelectedCase());
  });

  es.addEventListener("debate_progress", (e) => {
    if (!state.snapshot) return;
    const ev = JSON.parse(e.data);
    const matchingCase = (state.snapshot.cases || []).find((c) => c.case_id === ev.case_id);
    if (matchingCase) {
      matchingCase.debate_session = matchingCase.debate_session || { submissions: [], orchestrator_verdict: { collected_responses: {} } };
      matchingCase.debate_session.submissions = matchingCase.debate_session.submissions || [];
      matchingCase.debate_session.submissions.push(ev.submission);
      matchingCase.debate_session.orchestrator_verdict = matchingCase.debate_session.orchestrator_verdict || { collected_responses: {} };
      matchingCase.debate_session.orchestrator_verdict.collected_responses = matchingCase.debate_session.orchestrator_verdict.collected_responses || {};
      if (ev.submission?.agent_id && ev.submission.agent_id !== "AGENT_ORCH") {
        matchingCase.debate_session.orchestrator_verdict.collected_responses[ev.submission.agent_id] = ev.submission;
      }
      if (state.selectedView === "cockpit" && getSelectedCase()?.case_id === ev.case_id) {
        renderExplainabilityView(matchingCase);
      }
    }
  });

  es.addEventListener("confidence_updated", (e) => {
    if (!state.snapshot) return;
    const ev = JSON.parse(e.data);
    const matchingCase = (state.snapshot.cases || []).find((c) => c.case_id === ev.case_id || c.investigation_id === ev.investigation_id);
    if (ev.confidence_breakdown && matchingCase) {
      matchingCase.confidence = ev.confidence_breakdown;
      matchingCase.severity = ev.confidence_breakdown.tier || matchingCase.severity;
      renderCaseSelectors();
      renderCommandCenter();
      if (state.selectedView === "cockpit" && getSelectedCase()?.case_id === matchingCase.case_id) {
        renderCockpit();
      }
    }
  });

  es.addEventListener("orchestrator_verdict", (e) => {
    if (!state.snapshot) return;
    const ev = JSON.parse(e.data);
    const matchingCase = (state.snapshot.cases || []).find((c) => c.case_id === ev.case_id || c.investigation_id === ev.investigation_id);
    if (matchingCase && ev.verdict) {
      matchingCase.debate_session = matchingCase.debate_session || {};
      matchingCase.debate_session.orchestrator_verdict = ev.verdict;
      if (state.selectedView === "cockpit" && getSelectedCase()?.case_id === matchingCase.case_id) {
        renderExplainabilityView(matchingCase);
      }
    }
    showToast(`Orchestrator Verdict: ${ev.verdict?.winning_claim || "Converged"} (${ev.verdict?.final_orchestrator_confidence ?? "—"}/100)`);
  });

  es.addEventListener("audit_event", (e) => {
    if (!state.snapshot) return;
    const ev = JSON.parse(e.data);
    const matchingCase = (state.snapshot.cases || []).find((c) => c.case_id === ev.case_id);
    if (matchingCase) {
      matchingCase.audit_trail = matchingCase.audit_trail || [];
      if (!matchingCase.audit_trail.some((a) => a.audit_id === ev.audit_id)) {
        matchingCase.audit_trail.push(ev);
      }
      if (state.selectedView === "cockpit" && getSelectedCase()?.case_id === ev.case_id) {
        renderCockpit();
      }
    }
  });

  es.addEventListener("transaction", (e) => {
    if (!state.snapshot) return;
    const tx = JSON.parse(e.data);
    state.snapshot.recent_transactions.unshift(tx);
    state.snapshot.recent_transactions = state.snapshot.recent_transactions.slice(0, 60);
    state.snapshot.stats.total_events = (state.snapshot.stats.total_events || 0) + 1;
    state.snapshot.stats.total_volume_inr = (state.snapshot.stats.total_volume_inr || 0) + Number(tx.amount_inr || 0);
    if (state.selectedView === "command") {
      renderCommandCenter();
    }
    if (tx.ring_id && state.selectedView === "graph" && tx.ring_id === state.selectedGraphRingId) {
      loadGraphForRing(tx.ring_id);
    }
  });

  es.addEventListener("timeline_step", (e) => {
    pushLiveTimelineEvent(JSON.parse(e.data));
  });

  es.addEventListener("case_updated", (e) => {
    if (!state.snapshot) return;
    const updated = JSON.parse(e.data);
    const idx = (state.snapshot.cases || []).findIndex((c) => c.case_id === updated.case_id);
    const prevStatus = idx >= 0 ? state.snapshot.cases[idx].status : null;
    if (idx === -1) {
      state.snapshot.cases.unshift(updated);
      state.selectedCaseId = updated.case_id;
      state.selectedGraphRingId = updated.ring_id;
    } else {
      state.snapshot.cases[idx] = updated;
    }
    if (updated.status === "GEMINI_CONFIG_REQUIRED" || updated.status === "GEMINI_RUNTIME_ERROR") {
      if (updated.status === "GEMINI_CONFIG_REQUIRED" && state.snapshot.gemini) {
        state.snapshot.gemini.invalid_key = true;
      }
      showToast(`Gemini required for ${updated.case_id}: ${updated.status}`);
    } else if (updated.status === "INVESTIGATING" && idx === -1) {
      showToast(`Case ${updated.case_id} created — Gemini Swarm Investigating ${updated.ring_id}`);
    } else if (prevStatus === "INVESTIGATING" && updated.status === "OPEN") {
      showToast(`Investigation Completed: ${updated.case_id} (${updated.confidence.final_score}/100)`);
    }
    state.snapshot.stats.active_rings = state.snapshot.cases.filter(
      (c) => !["FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE", "GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR"].includes(c.status)
    ).length;
    state.snapshot.stats.funds_protected_inr = state.snapshot.cases
      .filter((c) => !["FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE", "GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR"].includes(c.status))
      .reduce((acc, c) => acc + c.total_exposure_inr, 0);
    renderAll();
    if (state.selectedView === "graph" && updated.ring_id === state.selectedGraphRingId) {
      loadGraphForRing(updated.ring_id);
    }
  });

  es.onerror = () => {
    document.getElementById("sseStatusText").textContent = "RECONNECTING…";
  };
  es.onopen = async () => {
    document.getElementById("sseStatusText").textContent = "LIVE TELEMETRY";
    if (sseConnectedOnce) {
      try {
        state.snapshot = await apiGet("/api/state");
        renderAll();
      } catch {
        // ignore transient reconnect fetch errors
      }
    }
    sseConnectedOnce = true;
  };
}

async function bootstrap() {
  wireEvents();
  connectSse();
  try {
    state.snapshot = await apiGet("/api/state");
    renderAll();
    if (state.selectedGraphRingId) {
      loadGraphForRing(state.selectedGraphRingId);
    }
  } catch (err) {
    showToast("Failed to load initial Sentinel AI state");
    console.error(err);
  }
}

bootstrap();
