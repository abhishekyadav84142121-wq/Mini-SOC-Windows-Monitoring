/**
 * Mini SOC - Windows Security Operations Center
 * Frontend JS Engine: CSRF-safe AJAX, Charts, Real Windows Log Collection & Alert Triage
 */

let riskChartInstance = null;
let timelineChartInstance = null;
let eventTypeChartInstance = null;

document.addEventListener('DOMContentLoaded', function () {
    if (document.getElementById('riskChart')) {
        initDashboardCharts();
    }
});

/**
 * Retrieves CSRF token injected in <meta name="csrf-token">
 */
function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
}

/**
 * Wrapper around fetch() that attaches CSRF token automatically on non-GET requests.
 */
function socFetch(url, options = {}) {
    const opts = Object.assign({}, options);
    const method = (opts.method || 'GET').toUpperCase();
    opts.headers = Object.assign({}, opts.headers || {});
    if (method !== 'GET' && method !== 'HEAD') {
        opts.headers['X-CSRF-Token'] = getCsrfToken();
    }
    return fetch(url, opts);
}

/**
 * Safe HTML escaper to prevent XSS when inserting dynamic data into DOM.
 */
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"']/g, function (m) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[m];
    });
}

/**
 * Toast Notification Utility
 */
function showSocToast(message, type = 'info') {
    let toastContainer = document.getElementById('socToastContainer');
    if (!toastContainer) {
        toastContainer = document.createElement('div');
        toastContainer.id = 'socToastContainer';
        toastContainer.style.position = 'fixed';
        toastContainer.style.bottom = '20px';
        toastContainer.style.right = '20px';
        toastContainer.style.zIndex = '9999';
        document.body.appendChild(toastContainer);
    }

    const toast = document.createElement('div');
    const colorMap = {
        success: '#10b981',
        danger: '#ef4444',
        warning: '#f59e0b',
        info: '#06b6d4'
    };
    const iconMap = {
        success: 'bi-check-circle-fill',
        danger: 'bi-exclamation-triangle-fill',
        warning: 'bi-shield-exclamation',
        info: 'bi-info-circle-fill'
    };
    const borderCol = colorMap[type] || '#06b6d4';
    const icon = iconMap[type] || 'bi-info-circle-fill';

    toast.className = 'toast show align-items-center text-white border-0 mb-2';
    toast.style.backgroundColor = '#121722';
    toast.style.borderLeft = `4px solid ${borderCol}`;
    toast.style.boxShadow = '0 10px 25px rgba(0,0,0,0.5)';
    toast.style.minWidth = '300px';
    toast.style.maxWidth = '420px';

    toast.innerHTML = `
        <div class="d-flex p-2">
            <div class="toast-body d-flex align-items-center gap-2">
                <i class="bi ${icon}" style="color: ${borderCol}; font-size: 1.1rem;"></i>
                <span style="font-size: 0.84rem;">${escapeHtml(message)}</span>
            </div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" onclick="this.closest('.toast').remove()"></button>
        </div>
    `;

    toastContainer.appendChild(toast);
    setTimeout(() => {
        toast.remove();
    }, 5500);
}

/**
 * Fetch and Render Charts on Dashboard
 */
function initDashboardCharts() {
    socFetch('/api/dashboard-stats')
        .then(response => response.json())
        .then(data => {
            renderRiskChart(data.risk_distribution || {});
            renderTimelineChart(data.timeline || []);
            renderEventTypeChart(data.event_type_distribution || []);
        })
        .catch(err => console.error('Error loading SOC chart metrics:', err));
}

function renderRiskChart(riskData) {
    const ctx = document.getElementById('riskChart');
    if (!ctx || typeof Chart === 'undefined') return;

    if (riskChartInstance) riskChartInstance.destroy();

    const low = riskData.LOW || 0;
    const med = riskData.MEDIUM || 0;
    const high = riskData.HIGH || 0;
    const crit = riskData.CRITICAL || 0;

    riskChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Low', 'Medium', 'High', 'Critical'],
            datasets: [{
                data: [low, med, high, crit],
                backgroundColor: ['#10b981', '#f59e0b', '#ef4444', '#b91c1c'],
                borderColor: '#121722',
                borderWidth: 2,
                hoverOffset: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#94a3b8', font: { size: 11 } }
                }
            },
            cutout: '68%'
        }
    });
}

function renderTimelineChart(timeline) {
    const ctx = document.getElementById('timelineChart');
    if (!ctx || typeof Chart === 'undefined') return;

    if (timelineChartInstance) timelineChartInstance.destroy();

    const hasData = timeline && timeline.length > 0;
    const labels = hasData ? timeline.map(item => item.label || item.time.slice(-5)) : ['No Events'];
    const failedCounts = hasData ? timeline.map(item => item.failed || 0) : [0];
    const successCounts = hasData ? timeline.map(item => item.success || 0) : [0];
    const totalCounts = hasData ? timeline.map(item => item.count || 0) : [0];

    timelineChartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Total Events',
                    data: totalCounts,
                    borderColor: '#06b6d4',
                    backgroundColor: 'rgba(6, 182, 212, 0.12)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.3,
                    pointBackgroundColor: '#06b6d4',
                    pointRadius: 3
                },
                {
                    label: 'Failed (4625)',
                    data: failedCounts,
                    borderColor: '#ef4444',
                    backgroundColor: 'rgba(239, 68, 68, 0.08)',
                    borderWidth: 2,
                    fill: false,
                    tension: 0.3,
                    pointBackgroundColor: '#ef4444',
                    pointRadius: 3
                },
                {
                    label: 'Successful (4624)',
                    data: successCounts,
                    borderColor: '#10b981',
                    backgroundColor: 'rgba(16, 185, 129, 0.08)',
                    borderWidth: 2,
                    fill: false,
                    tension: 0.3,
                    pointBackgroundColor: '#10b981',
                    pointRadius: 3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: {
                    grid: { color: '#1e293b' },
                    ticks: { color: '#64748b', font: { size: 10 } }
                },
                y: {
                    grid: { color: '#1e293b' },
                    ticks: { color: '#64748b', font: { size: 10 }, precision: 0 },
                    beginAtZero: true
                }
            },
            plugins: {
                legend: {
                    position: 'top',
                    align: 'end',
                    labels: { color: '#94a3b8', font: { size: 10 }, boxWidth: 10 }
                }
            }
        }
    });
}

function renderEventTypeChart(typesData) {
    const ctx = document.getElementById('eventTypeChart');
    if (!ctx || typeof Chart === 'undefined') return;

    if (eventTypeChartInstance) eventTypeChartInstance.destroy();

    const hasData = typesData && typesData.length > 0;
    const labels = hasData ? typesData.map(d => d.type.replace(/_/g, ' ')) : ['No Events'];
    const counts = hasData ? typesData.map(d => d.count) : [0];

    eventTypeChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Event Count',
                data: counts,
                backgroundColor: '#3b82f6',
                borderRadius: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { color: '#94a3b8', font: { size: 9 } }
                },
                y: {
                    grid: { color: '#1e293b' },
                    ticks: { color: '#64748b', font: { size: 10 }, precision: 0 },
                    beginAtZero: true
                }
            },
            plugins: {
                legend: { display: false }
            }
        }
    });
}

/**
 * REAL WINDOWS SECURITY LOG COLLECTION (Read-Only)
 */
function collectWindowsLogs(btnEl) {
    if (btnEl) {
        btnEl.disabled = true;
        btnEl.dataset.origHtml = btnEl.innerHTML;
        btnEl.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Reading Logs...';
    }
    showSocToast('Querying local Windows Security Event Logs (read-only: 4624/4625/4634)...', 'info');

    socFetch('/api/windows/collect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ max_events: 200 })
    })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                showSocToast(data.message, 'success');
                setTimeout(() => window.location.reload(), 900);
            } else {
                const msg = data.message || 'Unable to read Windows Security Event Logs.';
                showSocToast(msg, 'warning');
                const errBanner = document.getElementById('collectorStatusText');
                if (errBanner) {
                    errBanner.innerText = msg;
                }
                const errBadge = document.getElementById('collectorStatusBadge');
                if (errBadge) {
                    errBadge.className = 'badge badge-risk-medium';
                    errBadge.innerText = data.status || 'ERROR';
                }
                setTimeout(() => window.location.reload(), 2000);
            }
        })
        .catch(err => {
            console.error('Windows log collection error:', err);
            showSocToast('Network or server error querying Windows Security Log endpoint.', 'danger');
        })
        .finally(() => {
            if (btnEl) {
                btnEl.disabled = false;
                if (btnEl.dataset.origHtml) btnEl.innerHTML = btnEl.dataset.origHtml;
            }
        });
}

/**
 * DEMO MODE ACTIONS (Explicitly isolated from REAL / APP data)
 */
function generateDemoEvents() {
    showSocToast('Loading explicitly labeled synthetic DEMO DATA (RFC 5737)...', 'info');
    socFetch('/api/demo/generate', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                showSocToast(data.message, 'success');
                setTimeout(() => window.location.reload(), 700);
            } else {
                showSocToast(data.message || 'Failed to generate demo data.', 'danger');
            }
        })
        .catch(err => {
            showSocToast('Error triggering demo events.', 'danger');
            console.error(err);
        });
}

function simulateFailedLogin() {
    showSocToast('Generating 4 synthetic DEMO failed login events (RFC 5737 IP 198.51.100.42)...', 'info');
    socFetch('/api/demo/simulate-failed-login', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                showSocToast(data.message, 'warning');
                setTimeout(() => window.location.reload(), 900);
            } else {
                showSocToast(data.message || 'Failed to simulate event.', 'danger');
            }
        })
        .catch(err => {
            showSocToast('Error simulating demo event.', 'danger');
            console.error(err);
        });
}

function clearDemoData() {
    if (!confirm('Clear ONLY synthetic DEMO DATA? Real Windows and App Auth records will NOT be touched.')) return;
    socFetch('/api/demo/clear', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                showSocToast(data.message, 'success');
                setTimeout(() => window.location.reload(), 700);
            } else {
                showSocToast(data.message || 'Failed to clear demo data.', 'danger');
            }
        })
        .catch(err => {
            showSocToast('Error clearing demo data.', 'danger');
            console.error(err);
        });
}

function refreshDashboard() {
    showSocToast('Refreshing SOC metrics...', 'info');
    socFetch('/api/dashboard-stats')
        .then(res => res.json())
        .then(stats => {
            const setVal = (id, val) => {
                const el = document.getElementById(id);
                if (el && val !== undefined) el.innerText = val;
            };
            setVal('statTotalEvents', stats.total_events);
            setVal('statFailedLogins', stats.failed_logins);
            setVal('statSuccessfulLogins', stats.successful_logins);
            setVal('statActiveAlerts', stats.active_alerts);
            setVal('statHighRiskEvents', stats.high_risk_events);
            setVal('statResolved', stats.resolved_alerts);

            renderRiskChart(stats.risk_distribution || {});
            renderTimelineChart(stats.timeline || []);
            renderEventTypeChart(stats.event_type_distribution || []);

            showSocToast('Dashboard metrics refreshed.', 'success');
        })
        .catch(err => {
            console.error('Error refreshing dashboard:', err);
            showSocToast('Failed to refresh dashboard metrics.', 'danger');
        });
}

/**
 * Alert Triage Actions: Update Status / Resolve Alert
 */
function resolveAlert(alertId) {
    if (!confirm(`Mark Alert #${alertId} as RESOLVED?`)) return;

    socFetch(`/api/alerts/${alertId}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
    })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                showSocToast(data.message, 'success');
                const row = document.getElementById(`alert-row-${alertId}`);
                if (row) {
                    row.setAttribute('data-status', 'RESOLVED');
                    const statusCell = row.querySelector('.alert-status-cell');
                    if (statusCell) {
                        statusCell.innerHTML = '<span class="badge badge-status-resolved"><i class="bi bi-check-all"></i> RESOLVED</span>';
                    }
                    const actionCell = row.querySelector('.alert-action-cell');
                    if (actionCell) {
                        actionCell.innerHTML = `<a href="/alerts/${alertId}" class="btn btn-sm btn-soc-secondary w-100 py-1" style="font-size: 0.72rem;"><i class="bi bi-eye"></i> View Case</a>`;
                    }
                }
                const setVal = (id, val) => {
                    const el = document.getElementById(id);
                    if (el && val !== undefined) el.innerText = val;
                };
                setVal('alertsOpenCount', data.open_alerts);
                setVal('alertsResolvedCount', data.resolved_count);
                setVal('statActiveAlerts', data.open_alerts);
                setVal('statResolved', data.resolved_count);
            } else {
                showSocToast(data.message || 'Unable to resolve alert.', 'danger');
            }
        })
        .catch(err => {
            showSocToast('Failed to resolve alert.', 'danger');
            console.error(err);
        });
}

function updateAlertWorkflow(alertId, status) {
    const notesEl = document.getElementById('investigationNotesInput');
    const notes = notesEl ? notesEl.value.trim() : '';

    socFetch(`/api/alerts/${alertId}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: status, notes: notes })
    })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                showSocToast(data.message, 'success');
                setTimeout(() => window.location.reload(), 600);
            } else {
                showSocToast(data.message || 'Failed to update alert status.', 'danger');
            }
        })
        .catch(err => {
            showSocToast('Server error updating alert status.', 'danger');
            console.error(err);
        });
}
