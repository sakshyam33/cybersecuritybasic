(function () {
    "use strict";

    // Show a real loading indicator only while the scan form is actually being
    // submitted. No progress percentages or fabricated steps are displayed.
    const scanForm = document.getElementById("scan-form");
    if (scanForm) {
        scanForm.addEventListener("submit", function () {
            const urlInput = document.getElementById("url");
            if (!urlInput || !urlInput.value.trim()) {
                return;
            }
            const button = document.getElementById("scan-button");
            const spinner = document.getElementById("scan-spinner");
            const label = button ? button.querySelector(".button-label") : null;
            const loading = document.getElementById("scan-loading");

            if (button) {
                button.disabled = true;
            }
            if (spinner) {
                spinner.classList.remove("d-none");
            }
            if (label) {
                label.textContent = "Scanning...";
            }
            if (loading) {
                loading.classList.remove("d-none");
            }
        });
    }

    // Confirm destructive history actions. The form still posts normally.
    document.querySelectorAll("form[data-confirm-delete]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const confirmed = window.confirm(
                "Delete this scan and all of its findings? This cannot be undone."
            );
            if (!confirmed) {
                event.preventDefault();
            }
        });
    });

    // Render the doughnut chart from real server-provided counts.
    const canvas = document.getElementById("findings-chart");
    if (canvas && typeof window.Chart !== "undefined") {
        let chartData;
        try {
            chartData = JSON.parse(canvas.dataset.chart || "{}");
        } catch (error) {
            chartData = {};
        }

        const values = [
            Number(chartData.Passed || 0),
            Number(chartData.Failed || 0),
            Number(chartData.Warning || 0),
            Number(chartData["Not Assessed"] || 0)
        ];
        const total = values.reduce(function (sum, value) { return sum + value; }, 0);

        if (total > 0) {
            new window.Chart(canvas, {
                type: "doughnut",
                data: {
                    labels: ["Passed", "Failed", "Warning", "Not Assessed"],
                    datasets: [{
                        data: values,
                        backgroundColor: ["#22c55e", "#ef4444", "#f59e0b", "#64748b"],
                        borderColor: "#111c33",
                        borderWidth: 3,
                        hoverOffset: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: "68%",
                    plugins: {
                        legend: {
                            position: "bottom",
                            labels: {
                                color: "#b8c7dc",
                                boxWidth: 10,
                                boxHeight: 10,
                                padding: 12,
                                font: { size: 11 }
                            }
                        },
                        tooltip: {
                            callbacks: {
                                label: function (context) {
                                    const value = Number(context.raw || 0);
                                    const percent = total ? Math.round((value / total) * 100) : 0;
                                    return " " + context.label + ": " + value + " (" + percent + "%)";
                                }
                            }
                        }
                    }
                }
            });
        }
    }
})();
