"use strict";

// ==========================================
// NETSHIELD - DASHBOARD JAVASCRIPT
// ==========================================

const API = {
    status: "/api/status",
    events: "/api/events",
    start: "/api/monitor/start",
    stop: "/api/monitor/stop",
    sync: "/api/alerts/sync",
    block: "/api/prevention/block",
    unblock: "/api/prevention/unblock",
    blocked: "/api/prevention/blocked-ips"
};

let threatChart = null;

// ==========================================
// HELPER FUNCTIONS
// ==========================================

async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
        headers: {
            "Content-Type": "application/json"
        },
        ...options
    });

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.message || data.error || "Request failed");
    }

    return data;
}

function updateText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
}

function showMessage(message) {
    window.alert(message);
}

// ==========================================
// SYSTEM STATUS
// ==========================================

async function loadStatus() {
    try {
        const data = await apiRequest(API.status);

        updateText("system-status", data.status.toUpperCase());
        updateText("total-events", data.total_events);
        updateText(
            "high-threats",
            (data.severity_summary.HIGH || 0) +
            (data.severity_summary.CRITICAL || 0)
        );

        updateText(
            "packets-processed",
            data.monitoring.packets_processed
        );

        updateText(
            "blocked-count",
            data.prevention.total_blocked_ips
        );

        updateText(
            "monitor-status",
            data.monitoring.capture_running ? "MONITORING" : "STOPPED"
        );

        updateText(
            "packet-description",
            data.monitoring.capture_running
                ? "Network monitoring is active"
                : "Network monitoring is inactive"
        );

        updateThreatChart(data.severity_summary);

    } catch (error) {
        console.error("Status error:", error);
        updateText("system-status", "CONNECTION ERROR");
    }
}

// ==========================================
// THREAT CHART
// ==========================================

function updateThreatChart(summary = {}) {
    const canvas = document.getElementById("threat-chart");

    if (!canvas || typeof Chart === "undefined") return;

    const labels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

    const values = labels.map(
        level => summary[level] || 0
    );

    if (threatChart) {
        threatChart.data.datasets[0].data = values;
        threatChart.update();
        return;
    }

    threatChart = new Chart(canvas, {
        type: "bar",
        data: {
            labels,
            datasets: [{
                label: "Security Events",
                data: values,
                backgroundColor: [
                    "#22c55e",
                    "#eab308",
                    "#f97316",
                    "#ef4444"
                ],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0
                    }
                }
            }
        }
    });
}

// ==========================================
// SECURITY EVENTS
// ==========================================

async function loadEvents() {
    try {
        const data = await apiRequest(API.events);
        const table = document.getElementById("events-table");

        if (!table) return;

        table.replaceChildren();

        if (!data.events.length) {
            const row = table.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 8;
            cell.textContent = "No security events recorded yet.";
            return;
        }

        data.events.forEach(event => {
            const row = table.insertRow();

            const values = [
                event.id,
                event.event_type,
                event.source_ip || "-",
                event.destination_ip || "-",
                event.protocol || "-",
                event.severity,
                event.status,
                event.created_at
            ];

            values.forEach(value => {
                const cell = row.insertCell();
                cell.textContent = value;
            });
        });

    } catch (error) {
        console.error("Events error:", error);
    }
}

// ==========================================
// START MONITORING
// ==========================================

async function startMonitoring() {
    try {
        const data = await apiRequest(API.start, {
            method: "POST"
        });

        showMessage(data.message);
        await loadStatus();

    } catch (error) {
        showMessage(error.message);
    }
}

// ==========================================
// STOP MONITORING
// ==========================================

async function stopMonitoring() {
    try {
        const data = await apiRequest(API.stop, {
            method: "POST"
        });

        showMessage(data.message);
        await loadStatus();

    } catch (error) {
        showMessage(error.message);
    }
}

// ==========================================
// SYNCHRONIZE ALERTS
// ==========================================

async function synchronizeAlerts() {
    try {
        const data = await apiRequest(API.sync, {
            method: "POST"
        });

        showMessage(
            `${data.saved_count} security alerts synchronized.`
        );

        await refreshDashboard();

    } catch (error) {
        showMessage(error.message);
    }
}

// ==========================================
// SIMULATED IP BLOCKING
// ==========================================

async function blockIP(event) {
    event.preventDefault();

    const ipInput = document.getElementById("ip-address");
    const reasonInput = document.getElementById("block-reason");

    if (!ipInput || !reasonInput) return;

    try {
        const data = await apiRequest(API.block, {
            method: "POST",
            body: JSON.stringify({
                ip_address: ipInput.value.trim(),
                reason: reasonInput.value.trim()
            })
        });

        showMessage(data.message);

        ipInput.value = "";
        reasonInput.value = "";

        await loadBlockedIPs();
        await loadStatus();

    } catch (error) {
        showMessage(error.message);
    }
}

// ==========================================
// LOAD SIMULATED BLOCK LIST
// ==========================================

async function loadBlockedIPs() {
    try {
        const data = await apiRequest(API.blocked);
        const table = document.getElementById("blocked-ips-table");

        if (!table) return;

        table.replaceChildren();

        if (!data.blocked_ips.length) {
            const row = table.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 4;
            cell.textContent = "No simulated blocked IPs.";
            return;
        }

        data.blocked_ips.forEach(item => {
            const row = table.insertRow();

            const values = [
                item.ip_address,
                item.reason,
                item.active ? "ACTIVE" : "INACTIVE",
                item.created_at
            ];

            values.forEach(value => {
                const cell = row.insertCell();
                cell.textContent = value;
            });

            const actionCell = row.insertCell();
            const button = document.createElement("button");

            button.textContent = "Unblock";
            button.type = "button";

            button.addEventListener("click", () => {
                unblockIP(item.ip_address);
            });

            actionCell.appendChild(button);
        });

    } catch (error) {
        console.error("Blocked IP error:", error);
    }
}

// ==========================================
// UNBLOCK IP
// ==========================================

async function unblockIP(ipAddress) {
    try {
        const data = await apiRequest(API.unblock, {
            method: "POST",
            body: JSON.stringify({
                ip_address: ipAddress
            })
        });

        showMessage(data.message);

        await loadBlockedIPs();
        await loadStatus();

    } catch (error) {
        showMessage(error.message);
    }
}

// ==========================================
// REFRESH DASHBOARD
// ==========================================

async function refreshDashboard() {
    await Promise.all([
        loadStatus(),
        loadEvents(),
        loadBlockedIPs()
    ]);
}

// ==========================================
// BUTTON EVENT LISTENERS
// ==========================================

document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("start-monitor")
        ?.addEventListener("click", startMonitoring);

    document.getElementById("stop-monitor")
        ?.addEventListener("click", stopMonitoring);

    document.getElementById("refresh-btn")
        ?.addEventListener("click", refreshDashboard);

    document.getElementById("sync-alerts")
        ?.addEventListener("click", synchronizeAlerts);

    document.getElementById("block-ip-form")
        ?.addEventListener("submit", blockIP);

    refreshDashboard();

    // Refresh dashboard data every 5 seconds.
    setInterval(refreshDashboard, 5000);
});