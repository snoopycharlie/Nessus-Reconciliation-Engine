/**
 * SOC Dashboard — app.js
 * ========================
 * Interactive visualizer for the Nessus Reconciliation Engine.
 *
 * Features:
 *  - Fetches /api/state and /api/audit on load and on 30s auto-refresh
 *  - Populates the asset vulnerability state table with sort & filter
 *  - Renders the chronological audit trail timeline
 *  - Handles the interactive event replay console (POST /api/replay)
 *  - Updates summary stats bar
 *  - Connection status indicator
 */

'use strict';

// ── Config ────────────────────────────────────────────────────────────────

const API_BASE       = '';              // same origin
const REFRESH_MS     = 30_000;         // 30 second auto-refresh
const SEVERITY_ORDER = { Critical: 4, High: 3, Medium: 2, Low: 1 };

// ── State ─────────────────────────────────────────────────────────────────

let _stateData  = [];   // array of state dicts from /api/state
let _auditData  = [];   // array of audit entries from /api/audit
let _activeFilter = 'all';
let _sortCol      = null;
let _sortDir      = 'asc';  // 'asc' | 'desc'
let _refreshTimer = null;

// ── DOM refs ──────────────────────────────────────────────────────────────

const $ = id => document.getElementById(id);

const elStatus        = $('connection-status');
const elStatusText    = $('status-text');
const elLastUpdated   = $('last-updated');
const elBtnRefresh    = $('btn-refresh');
const elStatTotal     = $('stat-total').querySelector('.stat-value');
const elStatCritical  = $('stat-critical').querySelector('.stat-value');
const elStatHigh      = $('stat-high').querySelector('.stat-value');
const elStatReview    = $('stat-review').querySelector('.stat-value');
const elStatAudit     = $('stat-audit-count').querySelector('.stat-value');
const elStateTbody    = $('state-tbody');
const elAuditTimeline = $('audit-timeline');
const elAuditSearch   = $('audit-search');
const elReplayInput   = $('replay-input');
const elBtnReplay     = $('btn-replay');
const elReplayOutput  = $('replay-output');
const elFilterBtns    = document.querySelectorAll('.filter-btn');

// ── Utilities ─────────────────────────────────────────────────────────────

function esc(str) {
  if (str == null) return '—';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTimestamp(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, {
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false,
    });
  } catch { return iso; }
}

function setStatus(state, text) {
  elStatus.className = `status-pill ${state}`;
  elStatusText.textContent = text;
}

function setLastUpdated() {
  elLastUpdated.textContent = `Updated ${fmtTimestamp(new Date().toISOString())}`;
}

// ── Severity badge ─────────────────────────────────────────────────────────

function severityBadge(severity) {
  const s = severity || 'Unknown';
  return `<span class="badge badge-${esc(s)}" title="${esc(s)}">
    <span class="sev-dot" aria-hidden="true"></span>${esc(s)}
  </span>`;
}

// ── Decision badge ─────────────────────────────────────────────────────────

const DECISION_LABELS = {
  ESTABLISHED:                        'Established',
  UPDATED_SAME_SOURCE_SEVERITY_CHANGE:'Severity Updated',
  UPDATED_SAME_SOURCE_EVENT_ONLY:     'Reconfirmed',
  UPDATED_HIGHER_PRIORITY_SOURCE:     'Priority Override',
  AMBIGUOUS_FALLBACK:                 'Ambiguous',
  RESOLVED_FROM_AMBIGUOUS:            'Resolved',
  NO_CHANGE_LOWER_PRIORITY_SOURCE:    'No Change (Priority)',
  NO_CHANGE_NOT_LATEST:               'No Change (Time)',
};

function decisionBadge(decision) {
  const label = DECISION_LABELS[decision] || decision;
  return `<span class="decision-badge dec-${esc(decision)}" title="${esc(decision)}">${esc(label)}</span>`;
}

// ── Stats bar ──────────────────────────────────────────────────────────────

function updateStats() {
  const total    = _stateData.length;
  const critical = _stateData.filter(s => s.current?.severity === 'Critical').length;
  const high     = _stateData.filter(s => s.current?.severity === 'High').length;
  const review   = _stateData.filter(s => s.current?.status === 'Review Needed').length;
  const audits   = _auditData.length;

  elStatTotal.textContent    = total;
  elStatCritical.textContent = critical;
  elStatHigh.textContent     = high;
  elStatReview.textContent   = review;
  elStatAudit.textContent    = audits;
}

// ── State Table ───────────────────────────────────────────────────────────

function filteredStates() {
  let rows = _stateData;
  if (_activeFilter === 'review') {
    rows = rows.filter(s => s.current?.status === 'Review Needed');
  } else if (_activeFilter !== 'all') {
    rows = rows.filter(s => s.current?.severity === _activeFilter);
  }
  return rows;
}

function sortedStates(rows) {
  if (!_sortCol) return rows;
  return [...rows].sort((a, b) => {
    let av, bv;
    if (_sortCol === 'ip')       { av = a.key?.ip;       bv = b.key?.ip; }
    if (_sortCol === 'cve')      { av = a.key?.cve;      bv = b.key?.cve; }
    if (_sortCol === 'severity') {
      av = SEVERITY_ORDER[a.current?.severity] || 0;
      bv = SEVERITY_ORDER[b.current?.severity] || 0;
    }
    if (av == null) av = '';
    if (bv == null) bv = '';
    const cmp = typeof av === 'number'
      ? av - bv
      : String(av).localeCompare(String(bv));
    return _sortDir === 'asc' ? cmp : -cmp;
  });
}

function renderStateTable() {
  const rows = sortedStates(filteredStates());

  if (rows.length === 0) {
    const msg = _stateData.length === 0
      ? 'No data yet. Run the CLI pipeline first.'
      : 'No vulnerabilities match the current filter.';
    elStateTbody.innerHTML = `
      <tr class="empty-row"><td colspan="8">
        <div class="empty-state"><span class="empty-icon">🔍</span><span>${esc(msg)}</span></div>
      </td></tr>`;
    return;
  }

  elStateTbody.innerHTML = rows.map(state => {
    const key    = state.key || {};
    const cur    = state.current || {};
    const source = cur.source || '—';
    const evId   = cur.event_id || '—';
    const ver    = state.version ?? '—';
    const statusClass = cur.status === 'Review Needed' ? 'status-review' : 'status-resolved';
    const statusIcon  = cur.status === 'Review Needed' ? '⚠' : '✓';

    return `<tr data-event-id="${esc(evId)}">
      <td><span class="cell-ip">${esc(key.ip)}</span></td>
      <td><span class="cell-cve">${esc(key.cve)}</span></td>
      <td><span class="cell-mono">${esc(key.port)}/${esc(key.protocol)}</span></td>
      <td>${severityBadge(cur.severity)}</td>
      <td><span class="${statusClass}">${statusIcon} ${esc(cur.status)}</span></td>
      <td><span class="cell-mono">${esc(source)}</span></td>
      <td><span class="version-pill">v${esc(ver)}</span></td>
      <td>
        <button class="btn-trace" data-event-id="${esc(evId)}"
          onclick="triggerReplay('${esc(evId)}')" title="Trace ${esc(evId)}" aria-label="Trace event ${esc(evId)}">
          Trace
        </button>
      </td>
    </tr>`;
  }).join('');
}

// ── Column sort ─────────────────────────────────────────────────────────────

document.querySelectorAll('.col-sortable').forEach(th => {
  th.addEventListener('click', () => {
    const col = th.dataset.sort;
    if (_sortCol === col) {
      _sortDir = _sortDir === 'asc' ? 'desc' : 'asc';
    } else {
      _sortCol = col;
      _sortDir = 'asc';
    }
    // Update ARIA
    document.querySelectorAll('.col-sortable').forEach(h => h.removeAttribute('aria-sort'));
    th.setAttribute('aria-sort', _sortDir === 'asc' ? 'ascending' : 'descending');
    renderStateTable();
  });
});

// ── Severity filter buttons ─────────────────────────────────────────────────

elFilterBtns.forEach(btn => {
  btn.addEventListener('click', () => {
    elFilterBtns.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    _activeFilter = btn.dataset.filter;
    renderStateTable();
  });
});

// ── Audit Timeline ─────────────────────────────────────────────────────────

function renderAudit(entries) {
  if (entries.length === 0) {
    elAuditTimeline.innerHTML = `
      <div class="empty-state">
        <span class="empty-icon">📋</span>
        <span>No audit entries yet.</span>
      </div>`;
    return;
  }

  elAuditTimeline.innerHTML = entries.map(a => {
    const prev = a.previous_state;
    const next = a.final_state || {};
    const prevSev = prev?.severity ?? null;
    const nextSev = next.severity ?? '—';
    const deltaHtml = prevSev
      ? `<div class="audit-state-delta">
           <span class="state-before">${esc(prevSev)}</span>
           <span class="state-arrow">→</span>
           <span class="state-after">${esc(nextSev)}</span>
         </div>`
      : `<div class="audit-state-delta">
           <span class="state-after">Initial: ${esc(nextSev)}</span>
         </div>`;

    return `
    <div class="audit-entry" data-decision="${esc(a.decision)}" role="listitem">
      <div class="audit-dot" title="${esc(a.decision)}" aria-hidden="true"></div>
      <div class="audit-content">
        <div class="audit-meta">
          <span class="audit-id">${esc(a.audit_id)}</span>
          ${decisionBadge(a.decision)}
          <span class="audit-vuln" title="${esc(a.ip)}:${esc(a.port)}/${esc(a.protocol)} ${esc(a.cve)}">
            ${esc(a.ip)}:${esc(a.port)} ${esc(a.cve)}
          </span>
        </div>
        <div class="audit-reason">${esc(a.reason)}</div>
        ${deltaHtml}
      </div>
    </div>`;
  }).join('');
}

// ── Audit search filter ────────────────────────────────────────────────────

elAuditSearch.addEventListener('input', () => {
  const q = elAuditSearch.value.trim().toLowerCase();
  if (!q) {
    renderAudit(_auditData);
    return;
  }
  const filtered = _auditData.filter(a =>
    (a.audit_id   || '').toLowerCase().includes(q) ||
    (a.decision   || '').toLowerCase().includes(q) ||
    (a.reason     || '').toLowerCase().includes(q) ||
    (a.ip         || '').toLowerCase().includes(q) ||
    (a.cve        || '').toLowerCase().includes(q) ||
    (a.event_ids_considered || []).some(id => id.toLowerCase().includes(q))
  );
  renderAudit(filtered);
});

// ── Replay Console ─────────────────────────────────────────────────────────

async function triggerReplay(eventId) {
  // Populate input and scroll to panel
  elReplayInput.value = eventId;
  document.querySelector('.panel-replay').scrollIntoView({ behavior: 'smooth', block: 'start' });
  await doReplay(eventId);
}

async function doReplay(eventId) {
  if (!eventId) return;

  elReplayOutput.innerHTML = `
    <div class="empty-state">
      <span class="empty-icon">⏳</span>
      <span>Replaying <code>${esc(eventId)}</code>…</span>
    </div>`;
  elBtnReplay.disabled = true;

  try {
    const res = await fetch(`${API_BASE}/api/replay`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ event_id: eventId }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      elReplayOutput.innerHTML = `<div class="replay-not-found">⚠ Server error: ${esc(err.error)}</div>`;
      return;
    }

    const data = await res.json();
    renderReplay(data);
  } catch (err) {
    elReplayOutput.innerHTML = `<div class="replay-not-found">⚠ Network error: ${esc(String(err))}</div>`;
  } finally {
    elBtnReplay.disabled = false;
  }
}

function renderReplay(data) {
  if (!data.found) {
    elReplayOutput.innerHTML = `
      <div class="replay-not-found">
        ⚠ Event <strong>${esc(data.event_id)}</strong> was not found in the current fixture set.
      </div>`;
    return;
  }

  const keysHtml = (data.keys || []).map(keyData => {
    const k       = keyData.key || {};
    const fs      = keyData.final_state || {};
    const entries = keyData.audit_entries_mentioning_this_event || [];
    const auth    = keyData.did_this_event_become_authoritative;

    const entriesHtml = entries.map(a => `
      <div class="replay-audit-entry">
        <span class="replay-audit-id">${esc(a.audit_id)}</span>
        <span class="replay-audit-reason">${esc(a.reason)}</span>
      </div>`).join('');

    return `
    <div class="replay-key-block">
      <div class="replay-key-label">Vulnerability</div>
      <div class="replay-key-info">${esc(k.ip)}:${esc(k.port)}/${esc(k.protocol)} · ${esc(k.cve)}</div>
      <div class="replay-key-info">Final: ${esc(fs.severity)} · ${esc(fs.status)} · source: ${esc(fs.source)}</div>
      <div class="replay-key-info" style="color:var(--text-muted)">
        Authoritative: ${auth ? esc(auth) : 'No (did not become authoritative)'}
      </div>
      <div style="margin-top:8px;border-top:1px solid var(--border);padding-top:6px;">
        ${entriesHtml || '<span style="color:var(--text-muted);font-size:0.75rem">No audit entries.</span>'}
      </div>
    </div>`;
  }).join('');

  elReplayOutput.innerHTML = `
    <div class="replay-event-header">
      <span class="replay-event-label" style="font-size:0.72rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.07em;">Event</span>
      <br/>
      <span class="replay-event-id">${esc(data.event_id)}</span>
    </div>
    ${keysHtml}`;
}

elBtnReplay.addEventListener('click', () => {
  const id = elReplayInput.value.trim();
  if (id) doReplay(id);
});

elReplayInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    const id = elReplayInput.value.trim();
    if (id) doReplay(id);
  }
});

// ── Data fetching ──────────────────────────────────────────────────────────

async function fetchData() {
  setStatus('', 'Loading…');
  elBtnRefresh.classList.add('spinning');

  let stateOk  = false;
  let auditOk  = false;

  try {
    const [stateRes, auditRes] = await Promise.all([
      fetch(`${API_BASE}/api/state`),
      fetch(`${API_BASE}/api/audit`),
    ]);

    if (stateRes.ok) {
      _stateData = await stateRes.json();
      if (!Array.isArray(_stateData)) _stateData = [];
      stateOk = true;
    }

    if (auditRes.ok) {
      _auditData = await auditRes.json();
      if (!Array.isArray(_auditData)) _auditData = [];
      auditOk = true;
    }

    if (stateOk && auditOk) {
      setStatus('online', 'Live');
    } else {
      setStatus('error', 'Partial data');
    }
  } catch (err) {
    setStatus('error', 'Offline');
    console.error('[SOC] Fetch error:', err);
  }

  updateStats();
  renderStateTable();
  renderAudit(_auditData);
  setLastUpdated();
  elBtnRefresh.classList.remove('spinning');
}

// ── Auto-refresh ───────────────────────────────────────────────────────────

function startAutoRefresh() {
  if (_refreshTimer) clearInterval(_refreshTimer);
  _refreshTimer = setInterval(fetchData, REFRESH_MS);
}

elBtnRefresh.addEventListener('click', () => {
  if (_refreshTimer) clearInterval(_refreshTimer);
  fetchData().then(startAutoRefresh);
});

// ── Boot ──────────────────────────────────────────────────────────────────

(async function boot() {
  await fetchData();
  startAutoRefresh();
})();
