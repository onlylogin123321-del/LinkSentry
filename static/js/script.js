const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");
const loadingState = document.getElementById("loadingState");
const errorMessage = document.getElementById("errorMessage");
const results = document.getElementById("results");

function showError(message) {
  errorMessage.textContent = message;
  errorMessage.hidden = false;
  results.hidden = true;
}

function setLoading(isLoading) {
  scanButton.disabled = isLoading;
  scanButton.querySelector(".button-label").textContent = isLoading ? "Scanning…" : "Analyse URL";
  loadingState.hidden = !isLoading;
}

function setCount(id, value) {
  document.getElementById(id).textContent = Number(value || 0).toLocaleString();
}

async function scanUrl() {
  const url = urlInput.value.trim();
  errorMessage.hidden = true;
  results.hidden = true;

  if (!url) {
    showError("Please enter a website URL to scan.");
    urlInput.focus();
    return;
  }

  setLoading(true);
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The scan could not be completed.");

    const stats = data.stats || {};
    setCount("maliciousCount", stats.malicious);
    setCount("suspiciousCount", stats.suspicious);
    setCount("harmlessCount", stats.harmless);
    setCount("undetectedCount", stats.undetected);
    document.getElementById("scannedUrl").textContent = data.url;
    document.getElementById("reportLink").href = data.report_url;

    const verdict = document.getElementById("verdict");
    const totalFlags = Number(stats.malicious || 0) + Number(stats.suspicious || 0);
    const completed = data.status === "completed";
    const title = document.getElementById("verdictTitle");
    const description = document.getElementById("verdictText");
    const symbol = document.getElementById("verdictSymbol");

    verdict.className = "verdict";
    if (!completed) {
      title.textContent = "Analysis is still processing";
      description.textContent = "Open the VirusTotal report to check the latest status.";
      symbol.textContent = "…";
      document.getElementById("resultState").textContent = "Processing";
    } else if (Number(stats.malicious || 0) > 0) {
      verdict.classList.add("bad");
      title.textContent = "Potentially malicious activity detected";
      description.textContent = `${stats.malicious} security engine(s) flagged this URL as malicious. Avoid visiting it.`;
      symbol.textContent = "!";
      document.getElementById("resultState").textContent = "Review required";
    } else if (totalFlags > 0) {
      verdict.classList.add("warn");
      title.textContent = "Suspicious signals found";
      description.textContent = `${stats.suspicious} security engine(s) marked this URL as suspicious. Use caution.`;
      symbol.textContent = "!";
      document.getElementById("resultState").textContent = "Caution";
    } else {
      title.textContent = "No detections reported";
      description.textContent = "No malicious or suspicious detections were returned in this analysis. This does not guarantee safety.";
      symbol.textContent = "✓";
      document.getElementById("resultState").textContent = "Completed";
    }
    results.hidden = false;
    results.scrollIntoView({behavior: "smooth", block: "start"});
  } catch (error) {
    showError(error.message || "Something went wrong. Please try again.");
  } finally {
    setLoading(false);
  }
}

scanButton.addEventListener("click", scanUrl);
urlInput.addEventListener("keydown", event => {
  if (event.key === "Enter") scanUrl();
});
