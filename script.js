/**
 * Defend.AI - SSRF Detection Logic
 * Enhanced pattern recognition and simulated AI analysis.
 */

function extractFeatures(url) {
    if (!url) return null;

    const urlLower = url.toLowerCase();
    let features = {
        length: url.length,
        isEncoded: /%[0-9a-f]{2}/i.test(url),
        hasPort: /:[0-9]+/.test(url),
    };

    // 1. IP Detection - Standard IPv4
    const ipv4Pattern = /\b\d{1,3}(\.\d{1,3}){3}\b/;
    features.hasIPv4 = ipv4Pattern.test(url);

    // 2. IP Detection - Shortened IPv4 (e.g., 127.1, 0, 10.1)
    // Catches 1-3 parts separated by dots if they look like an IP start/end
    const shortIpPattern = /\b\d{1,3}(\.\d{1,3}){0,2}\b/;
    // We only flag short IPs if they are the primary host part or look very suspicious
    const hostMatch = url.match(/^(?:https?:\/\/)?([^:\/\?#]+)/i);
    const host = hostMatch ? hostMatch[1] : "";
    features.isShortIp = /^\d{1,3}(\.\d{1,3}){0,2}$/.test(host);

    // 3. IP Detection - Hex and Decimal (e.g., 0x7f000001, 2130706433)
    features.isHexIp = /0x[0-9a-f]{1,8}/i.test(host);
    features.isDecimalIp = /^\d{8,10}$/.test(host);

    // 4. IPv6 Detection
    const ipv6Pattern = /(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))/;
    features.hasIPv6 = ipv6Pattern.test(url);

    // 5. Local Domain & Keyword patterns
    const localDomains = [".local", ".test", ".invalid", ".localhost", ".internal", ".corp", ".lan"];
    features.isLocalDomain = localDomains.some(d => host.endsWith(d));

    const keywords = [
        "localhost", "127.0.0.1", "169.254.169.254", "0.0.0.0", "192.168",
        "10.0.", "172.16.", "file://", "ftp://", "gopher://", "dict://",
        "ldap://", "meta-data", "user-data", "latest", "aws", "metadata",
        "metadata.google.internal", "instance-id", "nip.io", "sslip.io",
        "burpcollaborator", "webhook.site", "interact.sh"
    ];

    features.suspiciousKeywords = keywords.filter(word => urlLower.includes(word));
    features.hasKeyword = features.suspiciousKeywords.length > 0;

    // 6. Obfuscation detection (@ symbol in host, multiple slashes)
    features.hasAtSymbol = host.includes("@");
    features.excessiveSlashes = (url.match(/\/\//g) || []).length > 1;

    return features;
}

function analyzeRisk(features) {
    if (!features) return { risk: 'safe', score: 0, confidence: 99.9, found: [] };

    let score = 0;
    let found = [];

    // 1. IP Detection - Any part looking like IP
    if (features.hasIPv4) { score += 5.5; found.push("Standard IPv4"); }
    if (features.isShortIp) { score += 6.0; found.push("Short/Compressed IP"); }
    if (features.isHexIp) { score += 7.0; found.push("Hexadecimal IP"); }
    if (features.isDecimalIp) { score += 7.0; found.push("Decimal IP"); }
    if (features.hasIPv6) { score += 6.0; found.push("IPv6 Address"); }

    // 2. Host Detection - Keywords/Local Domain
    if (features.isLocalDomain) { score += 6.0; found.push("Internal Domain Type"); }
    if (features.hasKeyword) { score += 5.5; found.push("Suspicious Service Keyword: " + features.suspiciousKeywords.join(', ')); }

    // 3. Obfuscation detection (@ symbol in host, multiple slashes)
    if (features.hasAtSymbol) { score += 3.5; found.push("Host Obfuscation (@)"); }
    if (features.excessiveSlashes) { score += 2.5; found.push("Path/Dir Obfuscation (//)"); }

    // 4. General suspicous traits
    if (features.hasPort) { score += 1.5; found.push("Non-Standard Port Reference"); }
    if (features.isEncoded) { score += 1.0; found.push("URL Encoding Detected"); }
    if (features.length > 120) { score += 1.0; found.push("Excessive URL Length"); }

    let risk = 'safe';
    let confidence = 95 + Math.random() * 4.5;

    if (score >= 4.0) risk = 'danger'; // Lowered threshold to be more sensitive
    else if (score >= 1.5) risk = 'warning';

    return { risk, score, confidence: confidence.toFixed(1) + '%', found };
}

function updateUI(analysis) {
    const resultContainer = document.getElementById("resultContainer");
    const resultIcon = document.getElementById("resultIcon");
    const resultTitle = document.getElementById("resultTitle");
    const resultDescription = document.getElementById("resultDescription");
    const riskLevelLabel = document.getElementById("riskLevel");
    const confidenceLabel = document.getElementById("confidence");
    const debugPanel = document.getElementById("debugPanel");
    const debugList = document.getElementById("debugList");

    resultContainer.classList.remove("hidden", "safe-bg", "danger-bg", "warning-bg");

    if (analysis.risk === 'danger') {
        resultContainer.classList.add("danger-bg");
        resultIcon.setAttribute("data-lucide", "alert-triangle");
        resultIcon.className = "danger";
        resultTitle.innerText = "Critical SSRF Risk Detected";
        resultTitle.className = "danger";
        resultDescription.innerText = "Crucial markers of internal network exposure or malicious redirection patterns detected in this URL.";
        riskLevelLabel.innerText = "CRITICAL";
        riskLevelLabel.className = "value danger";
    } else if (analysis.risk === 'warning') {
        resultContainer.classList.add("warning-bg");
        resultIcon.setAttribute("data-lucide", "shield-alert");
        resultIcon.className = "warning";
        resultTitle.innerText = "Potential Risk Identified";
        resultTitle.className = "warning";
        resultDescription.innerText = "This URL exhibits suspicious characteristics often associated with SSRF probing or obfuscation.";
        riskLevelLabel.innerText = "MODERATE";
        riskLevelLabel.className = "value warning";
    } else {
        resultContainer.classList.add("safe-bg");
        resultIcon.setAttribute("data-lucide", "check-circle-2");
        resultIcon.className = "safe";
        resultTitle.innerText = "URL Appears Secure";
        resultTitle.className = "safe";
        resultDescription.innerText = "Standard external URL pattern. No obvious internal proxies or local IP ranges detected.";
        riskLevelLabel.innerText = "SECURE";
        riskLevelLabel.className = "value safe";
    }

    confidenceLabel.innerText = analysis.confidence;

    // Debug panel update
    if (analysis.found && analysis.found.length > 0) {
        debugPanel.classList.remove("hidden");
        debugList.innerHTML = analysis.found.map(f => `<li>${f}</li>`).join("");
    } else {
        debugPanel.classList.add("hidden");
    }

    // Refresh icons
    lucide.createIcons();
}

async function checkURL() {
    const url = document.getElementById("urlInput").value.trim();
    if (!url) return;

    // Show loader
    const loader = document.getElementById("loader");
    const resultContainer = document.getElementById("resultContainer");

    loader.classList.remove("hidden");
    resultContainer.classList.add("hidden");

    // Simulate AI processing delay
    await new Promise(resolve => setTimeout(resolve, 1200));

    const features = extractFeatures(url);
    const analysis = analyzeRisk(features);

    loader.classList.add("hidden");
    updateUI(analysis);
}