const ctxTimeline = document.getElementById('timeLineChart').getContext('2d');
const ctxProto = document.getElementById('protoChart').getContext('2d');

let timeLineChart = new Chart(ctxTimeline, {
    type: 'line',
    data: { 
        labels: [], 
        datasets: [{ 
            label: 'Packets Processed', 
            data: [], 
            borderColor: '#38bdf8', 
            backgroundColor: 'rgba(56, 189, 248, 0.1)',
            fill: true,
            tension: 0.3 
        }] 
    },
    options: { 
        responsive: true, 
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#f8fafc' } } },
        scales: { 
            x: { 
                grid: { color: '#1e2937' }, ticks: { color: '#f1f5f9' },
                title: { display: true, text: 'Time of Capture (HH:MM:SS)', color: '#38bdf8', font: { weight: 'bold' } }
            }, 
            y: { 
                grid: { color: '#1e2937' }, ticks: { color: '#f1f5f9' },
                title: { display: true, text: 'Packet Count (Per Second)', color: '#38bdf8', font: { weight: 'bold' } }
            } 
        } 
    }
});

let protoChart = new Chart(ctxProto, {
    type: 'doughnut',
    data: { 
        labels: [], 
        datasets: [{ data: [], backgroundColor: ['#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#64748b'] }] 
    },
    options: { 
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { position: 'right', labels: { color: '#f8fafc', padding: 15 } } } 
    }
});

function pullDashboardMetrics() {
    fetch('/api/stats')
        .then(res => res.json())
        .then(data => {
            document.getElementById('pkt-counter').innerText = data.total_packets;
            timeLineChart.data.labels = data.timeline.map(item => item.time);
            timeLineChart.data.datasets[0].data = data.timeline.map(item => item.count);
            timeLineChart.update();

            protoChart.data.labels = Object.keys(data.protocols);
            protoChart.data.datasets[0].data = Object.values(data.protocols);
            protoChart.update();

            let tableBody = '';
            if(!data.top_talkers || data.top_talkers.length === 0) {
                tableBody = `<tr><td colspan="3" class="text-center text-muted py-4">Compiling baseline data profiles...</td></tr>`;
            } else {
                data.top_talkers.forEach(host => {
                    tableBody += `<tr>
                        <td>
                            <span class="badge bg-dark border border-secondary font-monospace text-info fs-6 px-2 py-1">${host.ip}</span>
                            <small class="d-block mt-1" style="font-size: 0.8rem; color: #cbd5e1 !important; font-weight: 600;">🏷️ ${host.domain}</small>
                        </td>
                        <td class="fw-semibold text-white">${host.count} <span class="text-muted small">pkts</span></td>
                        <td class="text-warning fw-semibold">${(host.volume / 1024).toFixed(2)} KB</td>
                    </tr>`;
                });
            }
            document.getElementById('talkers-table').innerHTML = tableBody;
        }).catch(err => console.error("Metrics connection error:", err));

    fetch('/api/alerts')
        .then(res => res.json())
        .then(data => {
            let container = document.getElementById('alert-feed');
            let statusBadge = document.getElementById('system-status');
            
            if (!data || data.length === 0) {
                container.innerHTML = `
                    <div class="h-100 d-flex flex-column justify-content-center align-items-center text-center py-4">
                        <span class="text-success fs-3 mb-2">✓</span>
                        <p class="text-success fw-semibold m-0">No system operational anomalies flagged.</p>
                    </div>`;
                statusBadge.className = "status-badge bg-success text-white fw-bold";
                statusBadge.innerText = "✓ SYSTEM SAFE";
                return;
            }
            
            statusBadge.className = "status-badge bg-danger text-white fw-bold";
            statusBadge.innerText = "⚠️ SYSTEM THREAT DETECTED";

            let html = '';
            data.forEach(item => {
                html += `
                <div class="alert-row">
                    <div class="d-flex justify-content-between small text-danger fw-bold mb-1">
                        <span>⚠️ ${item.alert_type}</span>
                        <span style="color: #cbd5e1 !important; font-family: monospace; font-size: 0.85rem;">${item.timestamp}</span>
                    </div>
                    <div class="small text-white">Origin Target Host: <strong class="text-info">${item.src_ip}</strong></div>
                    <div class="small mt-1" style="color: #f1f5f9 !important; font-size: 0.85rem; font-weight: 500;">${item.description}</div>
                </div>`;
            });
            container.innerHTML = html;
        }).catch(err => console.error("Alert infrastructure reading fault:", err));
}

setInterval(pullDashboardMetrics, 2000);
pullDashboardMetrics();