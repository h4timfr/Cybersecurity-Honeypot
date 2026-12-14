let categoryChart = null;
let portChart = null;

async function loadData() {
    const res = await fetch("/data");
    const data = await res.json();

    // Fill stats
    document.getElementById("total").innerText = data.summary.total;
    document.getElementById("unique_ips").innerText = data.summary.unique_ips;
    document.getElementById("top_port").innerText = data.summary.most_targeted;

    // Fill logs
    const table = document.getElementById("attack_table");
    // Captured network bytes are untrusted text, never dashboard markup.
    table.replaceChildren();
    data.logs.forEach(entry => {
        const row = document.createElement("tr");
        for (const value of [entry.timestamp, entry.remote_ip, entry.port, String(entry.data).slice(0, 50)]) {
            const cell = document.createElement("td");
            cell.textContent = String(value);
            row.appendChild(cell);
        }
        table.appendChild(row);
    });

    // Charts
    renderCategoryChart(data.graph_categories);
    renderPortChart(data.graph_port);
}

// Attack Categories Pie Chart
function renderCategoryChart(categoryData) {
    const labels = Object.keys(categoryData);
    const values = Object.values(categoryData);

    if (categoryChart) categoryChart.destroy();

    categoryChart = new Chart(document.getElementById("categoryChart"), {
        type: 'pie',
        data: {
            labels,
            datasets: [{
                data: values,
                backgroundColor: [
                    "#e74c3c", "#3498db", "#f1c40f",
                    "#9b59b6", "#1abc9c", "#95a5a6"
                ]
            }]
        },
        options: {
            plugins: { legend: { labels: { color: "#fff" } } }
        }
    });
}

// Port Distribution Bar Chart
function renderPortChart(portData) {
    const labels = Object.keys(portData);
    const values = Object.values(portData);

    if (portChart) portChart.destroy();

    portChart = new Chart(document.getElementById("portChart"), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: "Hits",
                data: values,
                backgroundColor: "#3498db"
            }]
        },
        options: {
            plugins: { legend: { labels: { color: "#fff" } } },
            scales: {
                y: { beginAtZero: true, grid: { color: "#333" }, ticks: { color: "#fff" } },
                x: { grid: { color: "#333" }, ticks: { color: "#fff" } }
            }
        }
    });
}

loadData();
setInterval(loadData, 3000);
