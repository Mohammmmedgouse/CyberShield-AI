document.addEventListener("DOMContentLoaded", () => {

    const cyan = "#00f0ff";
    const magenta = "#ff2e88";
    const green = "#39ff8c";
    const danger = "#ff3860";
    const muted = "#9186ab";

    const palette = ["#00f0ff", "#ff2e88", "#7c3aed", "#39ff8c", "#ffb020", "#60a5fa", "#f472b6", "#a3e635", "#fb923c", "#38bdf8"];

    if (document.getElementById("categoryChart")) {
        new Chart(document.getElementById("categoryChart"), {
            type: "doughnut",
            data: {
                labels: categoryLabels,
                datasets: [{
                    data: categoryCounts,
                    backgroundColor: palette,
                    borderColor: "#120a22",
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "right",
                        labels: { color: "#f3eeff", font: { family: "JetBrains Mono", size: 11 } }
                    }
                }
            }
        });
    }

    if (document.getElementById("trendChart")) {
        new Chart(document.getElementById("trendChart"), {
            type: "line",
            data: {
                labels: trendDays,
                datasets: [
                    {
                        label: "Threats",
                        data: trendThreats,
                        borderColor: danger,
                        backgroundColor: "rgba(255,56,96,.12)",
                        tension: 0.35,
                        fill: true
                    },
                    {
                        label: "Safe",
                        data: trendSafe,
                        borderColor: green,
                        backgroundColor: "rgba(57,255,140,.1)",
                        tension: 0.35,
                        fill: true
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { ticks: { color: muted, font: { family: "JetBrains Mono", size: 10 } }, grid: { color: "rgba(255,255,255,.05)" } },
                    y: { ticks: { color: muted, font: { family: "JetBrains Mono", size: 10 } }, grid: { color: "rgba(255,255,255,.05)" } }
                },
                plugins: {
                    legend: { labels: { color: "#f3eeff", font: { family: "JetBrains Mono", size: 11 } } }
                }
            }
        });
    }

});
