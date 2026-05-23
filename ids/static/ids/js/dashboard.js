let trafficTable, alertList, totalPackets, attackCount, alertCount, alertBadge, statusBadge, threatIndicator, threatLabel, toggleDemo;
let captureBadge, captureMode, packetsCaptured, packetsAnalyzed, activeInterface, captureReason;

let chartInstance = null;

// Initialize DOM elements when page loads
function initElements() {
    trafficTable = document.getElementById("traffic-table");
    alertList = document.getElementById("alert-list");
    totalPackets = document.getElementById("total-packets");
    attackCount = document.getElementById("attack-count");
    alertCount = document.getElementById("alert-count");
    alertBadge = document.getElementById("alert-badge");
    statusBadge = document.getElementById("status-badge");
    threatIndicator = document.getElementById("threat-indicator");
    threatLabel = document.getElementById("threat-label");
    toggleDemo = document.getElementById("toggle-demo");
    captureBadge = document.getElementById("capture-badge");
    captureMode = document.getElementById("capture-mode");
    packetsCaptured = document.getElementById("packets-captured");
    packetsAnalyzed = document.getElementById("packets-analyzed");
    activeInterface = document.getElementById("active-interface");
    captureReason = document.getElementById("capture-reason");
    
    if (toggleDemo) {
        toggleDemo.addEventListener("click", toggleDemoMode);
    }
}

async function fetchJson(url) {
    const response = await fetch(url);
    return response.json();
}

function updateTraffic(rows) {
    if (!trafficTable) return;
    trafficTable.innerHTML = "";
    rows.slice(0, 15).forEach((row) => {
        const tr = document.createElement("tr");
        const rowClass = row.is_attack ? "table-danger" : "table-success";
        const timeLabel = row.timestamp ? new Date(row.timestamp).toLocaleTimeString("en-GB") : "--";
        tr.className = rowClass;
        tr.innerHTML = `
            <td><small>${timeLabel}</small></td>
            <td><code>${row.src_ip}</code></td>
            <td><code>${row.dst_ip}</code></td>
            <td>${row.protocol}</td>
            <td>${row.src_port}→${row.dst_port}</td>
            <td>
                ${row.is_attack ?
                    `<span class="badge bg-danger">${row.label}</span>` :
                    `<span class="badge bg-success">Normal</span>`
                }
            </td>
            <td>${(row.confidence * 100).toFixed(0)}%</td>
            <td><span class="badge bg-${row.severity === "Critical" ? "danger" : row.severity === "High" ? "warning" : "info"}">${row.severity}</span></td>
        `;
        trafficTable.appendChild(tr);
    });
}

function updateAlerts(alerts) {
    if (!alertList) return;
    alertList.innerHTML = "";
    if (alerts.length === 0) {
        const li = document.createElement("li");
        li.className = "list-group-item text-success";
        li.innerHTML = "✓ No Active Alerts";
        alertList.appendChild(li);
        return;
    }
    alerts.forEach((alert) => {
        const li = document.createElement("li");
        li.className = `list-group-item ${alert.level === "RED" ? "text-danger" : "text-warning"}`;
        const timeLabel = alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString("en-GB") : "--";
        li.innerHTML = `
            <small>${timeLabel}</small><br>
            ${alert.message}
            <br><small class="text-muted">${(alert.confidence * 100).toFixed(0)}% confidence</small>
        `;
        alertList.appendChild(li);
    });
}

function updateThreat(stats) {
    if (!threatIndicator || !threatLabel) return;
    
    let label = "Normal";
    let className = "threat-indicator";

    if (stats.critical_count > 0) {
        label = "🚨 ATTACK";
        className += " danger";
    } else if (stats.attacks > 0) {
        label = "⚠️ Suspicious";
        className += " warning";
    } else {
        label = "✓ Normal";
    }

    threatIndicator.className = className;
    threatLabel.textContent = label;
}

function updateUI(stats) {
    if (!totalPackets || !attackCount || !alertCount || !alertBadge || !statusBadge) return;
    
    totalPackets.textContent = stats.total;
    attackCount.textContent = stats.attacks;
    alertCount.textContent = stats.alert_count;
    alertBadge.textContent = `${stats.critical_count} Critical`;
    statusBadge.textContent = stats.demo_running ? "▶ Demo" : stats.replay_running ? "▶ Replay" : "Idle";
    statusBadge.className = stats.demo_running || stats.replay_running ? "badge rounded-pill text-bg-info" : "badge rounded-pill text-bg-secondary";
    toggleDemo.textContent = stats.demo_running ? "⏹ Stop Demo" : "▶ Start Demo";
    updateThreat(stats);
    updateCaptureStatus(stats);
}

function updateCaptureStatus(stats) {
    if (!captureBadge || !captureMode || !packetsCaptured || !packetsAnalyzed || !activeInterface || !captureReason) return;

    const capture = stats.capture_status || {};
    const mode = capture.mode || "idle";
    const fallbackReason = capture.fallback_reason || "";
    const isDemo = mode === "demo" || stats.demo_running;

    captureBadge.className = "badge rounded-pill capture-badge";
    if (isDemo) {
        captureBadge.classList.add("demo");
        captureBadge.textContent = "Capture: Demo";
        captureMode.textContent = fallbackReason ? `Demo Mode (${fallbackReason})` : "Demo Mode";
    } else if (mode === "real") {
        captureBadge.classList.add("real");
        captureBadge.textContent = "Capture: Real";
        captureMode.textContent = "Real Capture Active";
    } else {
        captureBadge.textContent = "Capture: Idle";
        captureMode.textContent = "Idle";
    }

    packetsCaptured.textContent = capture.packets_captured ?? 0;
    packetsAnalyzed.textContent = stats.packets_analyzed ?? stats.total ?? 0;
    activeInterface.textContent = capture.active_interface || "--";
    captureReason.textContent = fallbackReason ? `Demo Mode (${fallbackReason})` : "";
}

function updateChart(chartData) {
    if (chartInstance) {
        chartInstance.data.labels = chartData.time_labels || [];
        chartInstance.data.datasets[0].data = chartData.time_attack || [];
        chartInstance.update("none");
    }
}

async function refresh() {
    const [traffic, alerts, stats, chartData] = await Promise.all([
        fetchJson("/api/traffic/"),
        fetchJson("/api/alerts/"),
        fetchJson("/api/stats/"),
        fetchJson("/api/chart-data/"),
    ]);

    updateTraffic(traffic.traffic || []);
    updateAlerts(alerts.alerts || []);
    updateUI(stats);
    updateChart(chartData);
}

async function toggleDemoMode() {
    try {
        const response = await fetch("/api/toggle-demo/");
        const data = await response.json();
        console.log("Demo toggle response:", data);
        setTimeout(refresh, 100);
    } catch (error) {
        console.error("Error toggling demo:", error);
    }
}

async function simulate(attackType) {
    try {
        const response = await fetch(`/api/simulate/?type=${attackType}`);
        const data = await response.json();
        console.log("Simulate response:", data);
        setTimeout(refresh, 200);
    } catch (error) {
        console.error("Error simulating attack:", error);
    }
}

function initCharts() {
    const ctx = document.getElementById("trendChart");
    if (ctx) {
        if (chartInstance) {
            chartInstance.destroy();
        }
        chartInstance = new Chart(ctx, {
            type: "line",
            data: {
                labels: [],
                datasets: [
                    {
                        label: "Attacks",
                        data: [],
                        borderColor: "#f87171",
                        backgroundColor: "rgba(248, 113, 113, 0.1)",
                        tension: 0.35,
                        fill: true,
                    },
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        labels: { color: "#e5e7eb", font: { size: 11 } }
                    }
                },
                scales: {
                    x: { ticks: { color: "#9ca3af", font: { size: 10 } } },
                    y: { ticks: { color: "#9ca3af", font: { size: 10 } } }
                }
            }
        });
    }
}

// Initialize everything when DOM is ready
document.addEventListener("DOMContentLoaded", function() {
    initElements();
    initCharts();
    setInterval(refresh, 2000);
    refresh();
});
