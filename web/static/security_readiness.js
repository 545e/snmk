/* Session-only defensive security readiness checklist. No network or storage. */
(function () {
    "use strict";
    function summarize(checks) {
        const total = checks.length;
        const completed = checks.filter(Boolean).length;
        return { total, completed, remaining: total - completed };
    }

    function initialize(root) {
        if (!root || root.dataset.initialized === "true") return;
        const inputs = Array.from(root.querySelectorAll('input[type="checkbox"]'));
        const summary = root.querySelector("[data-readiness-summary]");
        const progress = root.querySelector("progress");
        const reset = root.querySelector("[data-readiness-reset]");
        if (!summary || !progress || !reset || !inputs.length) return;
        function render() {
            const state = summarize(inputs.map(input => input.checked));
            summary.textContent = state.completed + " of " + state.total +
                " self-reported checks complete; " + state.remaining + " remaining.";
            progress.max = state.total;
            progress.value = state.completed;
        }
        inputs.forEach(input => {
            input.checked = false;
            input.addEventListener("change", render);
        });
        reset.addEventListener("click", () => {
            inputs.forEach(input => { input.checked = false; });
            render();
        });
        root.dataset.initialized = "true";
        render();
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = { summarize, initialize };
    }
    if (typeof document !== "undefined") {
        const start = () => initialize(document.getElementById("securityReadinessChecklist"));
        if (document.readyState === "loading") {
            document.addEventListener("DOMContentLoaded", start, { once: true });
        } else {
            start();
        }
    }
})();
