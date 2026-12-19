
const fileInput = document.getElementById("login-file");
const uploadButton = document.getElementById("upload-investigate");
const clearButton = document.getElementById("clear-login-file");

let completedInvestigations = 0;

// Upload and investigate login dataset
uploadButton.addEventListener("click", async () => {

    const file = fileInput.files[0];
    const status = document.getElementById("upload-status");
    const results = document.getElementById("login-data");
    const suspiciousContainer =
        document.getElementById("suspicious-users");

    if (!file) {
        status.textContent = "Please select a file first.";
        return;
    }

    const formData = new FormData();
    formData.append("file", file);

    uploadButton.disabled = true;
    status.textContent = "Uploading and investigating dataset...";

    results.innerHTML = "";
    suspiciousContainer.innerHTML = "";

    try {
        const response = await fetch(
            "https://sentinelai-fy1j.onrender.com/upload/login",
            {
                method: "POST",
                body: formData
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Upload failed.");
        }

        status.textContent =
            "Dataset uploaded and investigated successfully!";

        // Display dataset summary
        const heading = document.createElement("h3");
        heading.textContent = "Dataset Analysis";
        results.appendChild(heading);

        const summary = [
            `File: ${data.filename}`,
            `Total records: ${data.total_records}`,
            `Failed logins: ${data.failed_logins}`,
            `Attack IP records: ${data.attack_ip_records}`,
            `Account takeover records: ${data.account_takeover_records}`,
            `Total users: ${data.total_users}`,
            `Suspicious users: ${data.suspicious_user_count}`
        ];

        summary.forEach(item => {
            const p = document.createElement("p");
            p.textContent = item;
            results.appendChild(p);
        });

        // Update dashboard
        document.getElementById("total-alerts").textContent =
            data.total_alerts;

        document.getElementById("login-alerts").textContent =
            data.login_alerts;

        completedInvestigations++;

        document.getElementById("investigation-count").textContent =
            completedInvestigations;

        // Display suspicious users
        displaySuspiciousUsers(data.suspicious_users || []);

    } catch (error) {
        status.textContent = "Error: " + error.message;
    } finally {
        uploadButton.disabled = false;
    }
});


// Suspicious users table with search, filters and details
function displaySuspiciousUsers(users) {

    const container = document.getElementById("suspicious-users");
    container.innerHTML = "";

    const heading = document.createElement("h3");
    heading.textContent = "Suspicious Users";
    container.appendChild(heading);

    if (users.length === 0) {
        const message = document.createElement("p");
        message.textContent = "No suspicious users found.";
        container.appendChild(message);
        return;
    }

    // Search box
    const search = document.createElement("input");
    search.type = "text";
    search.placeholder = "Search by User ID...";
    search.style.padding = "10px";
    search.style.margin = "10px 10px 10px 0";
    search.style.width = "220px";

    container.appendChild(search);

    // Risk filter
    const filter = document.createElement("select");
    filter.style.padding = "10px";
    filter.style.margin = "10px 0";

    ["All Risks", "High", "Medium"].forEach(optionText => {
        const option = document.createElement("option");
        option.value = optionText;
        option.textContent = optionText;
        filter.appendChild(option);
    });

    container.appendChild(filter);

    // Results count
    const count = document.createElement("p");
    container.appendChild(count);

    // Table
    const table = document.createElement("table");
    table.style.width = "100%";
    table.style.borderCollapse = "collapse";

    container.appendChild(table);

    // Show 10 users initially
    let visibleCount = 10;

    const loadMoreButton = document.createElement("button");
    loadMoreButton.textContent = "Show More Users";
    loadMoreButton.style.marginTop = "12px";

    container.appendChild(loadMoreButton);

    function renderTable() {

        table.innerHTML = "";

        // Search and filter
        const searchText = search.value.trim().toLowerCase();
        const selectedRisk = filter.value;

        const filteredUsers = users.filter(user => {

            const matchesSearch =
                String(user.user_id).toLowerCase().includes(searchText);

            const matchesRisk =
                selectedRisk === "All Risks" ||
                user.risk === selectedRisk;

            return matchesSearch && matchesRisk;
        });

        count.textContent =
            `Showing ${Math.min(visibleCount, filteredUsers.length)} of ${filteredUsers.length} users`;

        // Table headings
        const headers = [
            "User ID",
            "Failed Attempts",
            "Attack IP Events",
            "Account Takeover Events",
            "Risk Level",
            "Details"
        ];

        const headerRow = document.createElement("tr");

        headers.forEach(text => {
            const th = document.createElement("th");
            th.textContent = text;
            th.style.padding = "10px";
            th.style.border = "1px solid #ccc";
            headerRow.appendChild(th);
        });

        table.appendChild(headerRow);

        // Display filtered users
        filteredUsers.slice(0, visibleCount).forEach(user => {

            const row = document.createElement("tr");

            const values = [
                user.user_id,
                user.failed_attempts,
                user.attack_ip_events,
                user.takeover_events,
                user.risk
            ];

            values.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value ?? "-";
                cell.style.padding = "10px";
                cell.style.border = "1px solid #ccc";
                row.appendChild(cell);
            });

            // Expandable details
            const detailsCell = document.createElement("td");
            detailsCell.style.padding = "10px";
            detailsCell.style.border = "1px solid #ccc";

            const details = document.createElement("details");
            const summary = document.createElement("summary");

            summary.textContent = "View Details";
            details.appendChild(summary);

            const reasons = document.createElement("p");
            reasons.textContent =
                "Reasons: " + (user.reasons || []).join(", ");

           const ipList = user.suspicious_ips || [];

const ips = document.createElement("p");

ips.textContent =
    "Suspicious IPs: " +
    ipList.slice(0, 5).join(", ");
    ips.style.overflowWrap = "anywhere";

if (ipList.length > 5) {

    const moreButton = document.createElement("button");

    moreButton.textContent =
        `Show all ${ipList.length} IPs`;

    moreButton.style.marginTop = "8px";

    const allIPs = document.createElement("p");

    allIPs.textContent = ipList.join(", ");
    allIPs.style.display = "none";
    allIPs.style.overflowWrap = "anywhere";

    moreButton.addEventListener("click", () => {

        const isHidden = allIPs.style.display === "none";

        allIPs.style.display = isHidden ? "block" : "none";

        moreButton.textContent = isHidden
            ? "Hide IPs"
            : `Show all ${ipList.length} IPs`;
    });

    details.appendChild(moreButton);
    details.appendChild(allIPs);
}

details.appendChild(reasons);
details.appendChild(ips);
            detailsCell.appendChild(details);
            row.appendChild(detailsCell);

            table.appendChild(row);
        });

        loadMoreButton.style.display =
            visibleCount < filteredUsers.length ? "block" : "none";
    }

    // Search and filter events
    search.addEventListener("input", () => {
        visibleCount = 10;
        renderTable();
    });

    filter.addEventListener("change", () => {
        visibleCount = 10;
        renderTable();
    });

    // Show next 10 users
    loadMoreButton.addEventListener("click", () => {
        visibleCount += 10;
        renderTable();
    });

    renderTable();
}


// Clear selected file and all displayed login results
clearButton.addEventListener("click", () => {

    fileInput.value = "";

    document.getElementById("upload-status").textContent =
        "No file selected.";

    document.getElementById("login-data").innerHTML =
        "<p>Upload a dataset to see its results.</p>";

    document.getElementById("suspicious-users").innerHTML = "";

    document.getElementById("total-alerts").textContent = "-";
    document.getElementById("login-alerts").textContent = "-";
    document.getElementById("investigation-count").textContent = "0";

    completedInvestigations = 0;
});

// ========================================
// PHISHING EMAIL INVESTIGATION
// ========================================

const phishingFileInput = document.getElementById("phishing-file");
const phishingButton = document.getElementById("investigate-phishing");
const clearPhishingButton = document.getElementById("clear-phishing-file");

let phishingInvestigationCompleted = false;


// Upload and investigate phishing dataset
phishingButton.addEventListener("click", async () => {

    const file = phishingFileInput.files[0];

    const status = document.getElementById("phishing-status");
    const results = document.getElementById("phishing-data");
    const samplesContainer = document.getElementById("phishing-samples");

    if (!file) {
        status.textContent = "Please select a phishing dataset first.";
        return;
    }

    const formData = new FormData();
    formData.append("file", file);

    phishingButton.disabled = true;
    status.textContent = "Uploading and investigating phishing dataset...";

    results.innerHTML = "";
    samplesContainer.innerHTML = "";

    try {

        const response = await fetch(
            "https://sentinelai-fy1j.onrender.com/upload/phishing",
            {
                method: "POST",
                body: formData
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Phishing upload failed.");
        }

        status.textContent =
            "Phishing dataset analysed successfully!";

        // Display dataset summary
        const heading = document.createElement("h3");
        heading.textContent = "Phishing Dataset Analysis";
        results.appendChild(heading);

        const summary = [
            `File: ${data.filename}`,
            `Total valid records: ${data.total_records}`,
            `Legitimate emails: ${data.legitimate_emails}`,
            `Phishing emails: ${data.phishing_emails}`
        ];

        summary.forEach(item => {
            const p = document.createElement("p");
            p.textContent = item;
            results.appendChild(p);
        });

        // Update dashboard
        document.getElementById("phishing-alerts").textContent =
            data.phishing_emails;

        const loginAlerts =
            Number(document.getElementById("login-alerts").textContent) || 0;

        document.getElementById("total-alerts").textContent =
            loginAlerts + data.phishing_emails;

        // Update investigation count only for a new completed investigation
        if (!phishingInvestigationCompleted) {
            completedInvestigations++;
            phishingInvestigationCompleted = true;
        }

        document.getElementById("investigation-count").textContent =
            completedInvestigations;

        // Display phishing email samples
       
        // Display phishing email samples with pagination
        const samples = data.phishing_samples || [];
        const samplesPerPage = 10;
        let currentPage = 1;

        const sampleHeading = document.createElement("h3");
        sampleHeading.textContent =
            `Phishing Email Samples (${samples.length} emails)`;
        samplesContainer.appendChild(sampleHeading);

        const emailList = document.createElement("div");
        samplesContainer.appendChild(emailList);

        const pagination = document.createElement("div");
        pagination.style.marginTop = "20px";
        pagination.style.display = "flex";
        pagination.style.gap = "12px";

        const previousButton = document.createElement("button");
        previousButton.textContent = "← Previous";

        const pageInfo = document.createElement("span");

        const nextButton = document.createElement("button");
        nextButton.textContent = "Next →";

        pagination.appendChild(previousButton);
        pagination.appendChild(pageInfo);
        pagination.appendChild(nextButton);
        samplesContainer.appendChild(pagination);

        function displayEmailPage() {
            emailList.innerHTML = "";

            const start = (currentPage - 1) * samplesPerPage;
            const pageSamples = samples.slice(start, start + samplesPerPage);

            pageSamples.forEach((sample, index) => {
                const card = document.createElement("div");
                card.className = "card";
                card.style.marginTop = "12px";

                const title = document.createElement("h4");
                title.textContent = `Phishing Email ${start + index + 1}`;

                const emailText = document.createElement("p");
                emailText.textContent = sample.email_text;
                emailText.style.overflowWrap = "anywhere";

                const label = document.createElement("p");
                label.textContent = "Dataset label: " + sample.label;

                card.appendChild(title);
                card.appendChild(emailText);
                card.appendChild(label);
                emailList.appendChild(card);
            });

            const totalPages = Math.ceil(samples.length / samplesPerPage);

            pageInfo.textContent = `Page ${currentPage} of ${totalPages}`;

            previousButton.disabled = currentPage === 1;
            nextButton.disabled = currentPage === totalPages;
        }

        previousButton.addEventListener("click", () => {
            if (currentPage > 1) {
                currentPage--;
                displayEmailPage();
            }
        });

        nextButton.addEventListener("click", () => {
            const totalPages = Math.ceil(samples.length / samplesPerPage);

            if (currentPage < totalPages) {
                currentPage++;
                displayEmailPage();
            }
        });

        if (samples.length > 0) {
            displayEmailPage();
        } else {
            emailList.textContent = "No phishing emails found.";
            pagination.style.display = "none";
        }


    } catch (error) {

        status.textContent = "Error: " + error.message;

    } finally {

        phishingButton.disabled = false;

    }

});


// Clear phishing dataset and results
clearPhishingButton.addEventListener("click", () => {

    phishingFileInput.value = "";

    document.getElementById("phishing-status").textContent =
        "No file selected.";

    document.getElementById("phishing-data").innerHTML =
        "<p>Upload a dataset to see its results.</p>";

    document.getElementById("phishing-samples").innerHTML = "";

    document.getElementById("phishing-alerts").textContent = "-";

    const loginAlerts =
        Number(document.getElementById("login-alerts").textContent) || 0;

    document.getElementById("total-alerts").textContent =
        loginAlerts || "-";

    if (phishingInvestigationCompleted) {
        completedInvestigations--;
        phishingInvestigationCompleted = false;
    }

    document.getElementById("investigation-count").textContent =
        completedInvestigations;

});
// Run Phishing AI Investigation

// Run Phishing AI Investigation
document.getElementById("run-ai-phishing").addEventListener("click", async function () {

    const status = document.getElementById("ai-phishing-status");
    const results = document.getElementById("agent-results");

    status.textContent = "Qwen3 is analysing phishing emails...";
    results.innerHTML = "<p>Please wait. AI investigation is running...</p>";

    try {
        const response = await fetch(
            "https://sentinelai-fy1j.onrender.com/ai/investigate/phishing"
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "AI investigation failed.");
        }

        status.textContent = "AI investigation completed successfully.";

        results.innerHTML = `
            <h3>${data.agent}</h3>
            <p>Emails analysed: ${data.emails_analysed}</p>
            <div class="ai-analysis"></div>
        `;

        results.querySelector(".ai-analysis").textContent = data.ai_analysis;

    } catch (error) {
        status.textContent = "Investigation failed.";
        results.textContent = error.message;
    }
});


// Run Login AI Investigation
document.getElementById("run-ai-login").addEventListener("click", async function () {

    const status = document.getElementById("ai-login-status");
    const results = document.getElementById("login-agent-results");

    status.textContent = "Qwen3 is analysing login records...";
    results.textContent = "Please wait. Login investigation is running...";

    try {
        const response = await fetch(
            "https://sentinelai-fy1j.onrender.com/ai/investigate/login"
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Login AI investigation failed.");
        }

        status.textContent = "Login AI Investigation Completed Successfully!";

        results.textContent =
            "Agent: " + data.agent +
            "\nRecords analysed: " + data.records_analysed +
            "\n\nAI Analysis:\n" + data.ai_analysis;

    } catch (error) {
        status.textContent = "Login investigation failed.";
        results.textContent = error.message;
    }
});


// Generate Risk Assessment
document.getElementById("generate-risk-report")
.addEventListener("click", async function () {

    const button = this;

    const status = document.getElementById("risk-report-status");
    const results = document.getElementById("risk-report-results");

    const loginFiles = document.getElementById("risk-login-files").files;
    const phishingFiles = document.getElementById("risk-phishing-files").files;

    if (loginFiles.length === 0 && phishingFiles.length === 0) {
        status.textContent = "Please upload at least one dataset.";
        return;
    }

    if (loginFiles.length > 5 || phishingFiles.length > 5) {
        status.textContent = "Maximum 5 files per category.";
        return;
    }

    button.disabled = true;
    status.textContent = "SentinelAI is analysing your datasets...";
    results.textContent = "Generating security assessment...";

    try {
        const formData = new FormData();

        for (const file of loginFiles) {
            formData.append("login_files", file);
        }

        for (const file of phishingFiles) {
            formData.append("phishing_files", file);
        }

        const response = await fetch(
            "https://sentinelai-fy1j.onrender.com/ai/assess-risk",
            {
                method: "POST",
                body: formData
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Assessment failed.");
        }

        // Clear previous assessment
        results.replaceChildren();

        // Assessment title
        const heading = document.createElement("h3");
        heading.textContent = data.assessment_type;
        results.appendChild(heading);

        // Overall risk
      // Overall Risk Indicator
// Overall Risk Indicator
const overall = document.createElement("div");
overall.className = "overall-risk " + data.risk_level.toLowerCase();

overall.textContent = "OVERALL RISK: " + data.risk_level;

results.appendChild(overall);

        // Risk summary cards
    
        // Risk summary cards
        const riskSummary = document.createElement("div");
        riskSummary.className = "risk-summary";

        [
            ["HIGH", data.high_count, "high-risk"],
            ["MEDIUM", data.medium_count, "medium-risk"],
            ["LOW", data.low_count, "low-risk"]
        ].forEach(([name, count, className]) => {

            const card = document.createElement("div");
            card.className = "risk-card " + className;

            const title = document.createElement("h3");
            title.textContent = name + " RISK";

            const number = document.createElement("h2");
            number.textContent = count ?? 0;

            card.append(title, number);
            riskSummary.appendChild(card);
        });

        results.appendChild(riskSummary);
  

        // Security Assessment Summary
        const summaryHeading = document.createElement("h3");
        summaryHeading.textContent = "Security Assessment Summary";
        results.appendChild(summaryHeading);

        const summaryCard = document.createElement("div");
        summaryCard.className = "incident-card";

        const summaryDetails = [
    ["Total Records Analysed", data.total_records],
    ["Login Records", data.login_findings.length],
    ["Phishing Emails", data.phishing_findings.length],
    ["Cross-Dataset Matches", data.correlations.length]
];


        summaryDetails.forEach(([label, value]) => {
            const line = document.createElement("p");
            line.textContent = label + ": " + value;
            summaryCard.appendChild(line);
        });

        results.appendChild(summaryCard);

        // Qwen3 AI Security Report
        const reportHeading = document.createElement("h3");
        reportHeading.textContent = "Qwen3 AI Security Report";
        results.appendChild(reportHeading);

        const report = document.createElement("div");
        report.className = "ai-analysis";
        report.style.whiteSpace = "pre-wrap";
        report.textContent = data.risk_report || "No AI report available.";

        results.appendChild(report);

        status.textContent = "Risk assessment completed successfully!";

    } catch (error) {

        status.textContent = "Risk assessment failed.";
        results.textContent = error.message;
        console.error(error);

    } finally {
        button.disabled = false;
    }
});
lucide.createIcons();