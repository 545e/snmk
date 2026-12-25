(function () {
  "use strict";
  const input = document.getElementById("server");
  const check = document.getElementById("check");
  const open = document.getElementById("open");
  const openMap = document.getElementById("openMap");
  const status = document.getElementById("status");
  let connectedUrl = "";
  let requestGeneration = 0;
  let activeController = null;

  function normalize(value) {
    const url = new URL(String(value).trim());
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
      throw new Error("Enter a clean HTTPS server address.");
    }
    if (url.pathname !== "/" && url.pathname !== "") {
      throw new Error("Use the server root URL, without a path.");
    }
    return url.origin;
  }

  function show(message, isError) {
    status.textContent = message;
    status.className = isError ? "error" : "ok";
  }

  input.addEventListener("input", function () {
    requestGeneration += 1;
    if (activeController) activeController.abort();
    activeController = null;
    connectedUrl = "";
    openMap.disabled = open.disabled = true;
    status.textContent = "Not connected.";
    status.className = "";
  });

  check.addEventListener("click", async function () {
    connectedUrl = "";
    openMap.disabled = open.disabled = true;
    let url;
    try { url = normalize(input.value); }
    catch (error) { show(error.message, true); return; }
    check.disabled = true;
    show("Checking server connection…", false);
    const generation = ++requestGeneration;
    const controller = new AbortController();
    activeController = controller;
    const timeout = setTimeout(function () { controller.abort(); }, 10000);
    try {
      const response = await fetch(url + "/api/health/live", {
        method: "GET", mode: "cors", cache: "no-store", credentials: "omit",
        signal: controller.signal
      });
      if (!response.ok) throw new Error("Server returned HTTP " + response.status);
      const result = await response.json();
      if (generation !== requestGeneration) return;
      if (!result || typeof result !== "object" || !("status" in result)) {
        throw new Error("The endpoint did not return SNMK health data.");
      }
      connectedUrl = url;
      openMap.disabled = open.disabled = false;
      show("SNMK server responded. You can open its dashboard.", false);
    } catch (error) {
      if (generation !== requestGeneration) return;
      show("Connection not verified: " + error.message + ". Check server availability, TLS and CORS.", true);
    } finally {
      clearTimeout(timeout);
      if (generation === requestGeneration) check.disabled = false;
      if (activeController === controller) activeController = null;
    }
  });

  open.addEventListener("click", () => launch(""));
  openMap.addEventListener("click", () => launch("/?mapTab=phone#/map"));
  async function launch(path) {
    if (!connectedUrl) return;
    try {
      const browser = window.Capacitor && window.Capacitor.Plugins && window.Capacitor.Plugins.Browser;
      if (browser && typeof browser.open === "function") {
        await browser.open({ url: connectedUrl + path });
      } else {
        window.open(connectedUrl + path, "_blank", "noopener,noreferrer");
      }
    } catch (error) { show("Could not open browser: " + error.message, true); }
  }
})();
