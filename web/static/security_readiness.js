/* Session-only defensive security readiness checklist. No network or automatic storage. Optional local export. */
(function () {
    "use strict";
    function summarize(checks) {
        const total = checks.length;
        const completed = checks.filter(Boolean).length;
        return { total, completed, remaining: total - completed };
    }

    function buildActionPlan(tasks, date) {
        const state = summarize(tasks.map(task => task.checked));
        const lines = [
            "SNMK Security Readiness — Personal Action Plan",
            "Created: " + date,
            state.completed + " of " + state.total + " self-reported checks complete.",
            "Not an audit, security score or proof of protection.",
            "",
            "Remaining actions:"
        ];
        const pending = tasks.filter(task => !task.checked);
        if (!pending.length) lines.push("No remaining checklist items. Continue periodic review.");
        pending.forEach(task => {
            lines.push("- " + task.label);
            if (task.guidance) lines.push("  Next step: " + task.guidance);
        });
        lines.push("", "Completed (self-reported):");
        tasks.filter(task => task.checked).forEach(task => lines.push("- " + task.label));
        return lines.join("\n") + "\n";
    }

    function downloadActionPlan(text) {
        const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = "snmk-security-action-plan.txt";
        try {
            document.body.appendChild(link);
            link.click();
        } finally {
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
    }

    function initialize(root, exportPlan = downloadActionPlan) {
        if (!root || root.dataset.initialized === "true") return;
        const inputs = Array.from(root.querySelectorAll('input[type="checkbox"]'));
        const summary = root.querySelector("[data-readiness-summary]");
        const progress = root.querySelector("progress");
        const reset = root.querySelector("[data-readiness-reset]");
        const download = root.querySelector("[data-readiness-export]");
        const filter = root.querySelector("[data-readiness-filter]");
        const copy = root.querySelector("[data-readiness-copy]");
        const feedback = root.querySelector("[data-readiness-feedback]");
        if (!summary || !progress || !reset || !inputs.length) return;
        function render() {
            const state = summarize(inputs.map(input => input.checked));
            summary.textContent = state.completed + " of " + state.total +
                " self-reported checks complete; " + state.remaining + " remaining.";
            progress.max = state.total;
            progress.value = state.completed;
            if (filter) inputs.forEach(input => {
                const label = input.closest("label");
                if (!label) return;
                const visible = filter.value === "pending" ? !input.checked :
                    filter.value === "completed" ? input.checked : true;
                label.style.display = visible ? "flex" : "none";
            });
        }
        inputs.forEach(input => {
            input.checked = false;
            input.addEventListener("change", render);
        });
        if (filter) {
            filter.value = "all";
            filter.addEventListener("change", render);
        }
        reset.addEventListener("click", () => {
            inputs.forEach(input => { input.checked = false; });
            if (filter) filter.value = "all";
            if (feedback) feedback.textContent = "";
            render();
        });
        function currentPlan() {
            const tasks = inputs.map(input => ({
                checked: input.checked,
                label: input.closest("label")?.querySelector("[data-readiness-title]")?.textContent.trim()
                    || "Checklist item",
                guidance: input.closest("label")?.querySelector("[data-readiness-guidance]")?.textContent.trim()
                    || ""
            }));
            return buildActionPlan(tasks, new Date().toISOString());
        }
        if (download) download.addEventListener("click", () => {
            try {
                exportPlan(currentPlan());
                if (feedback) feedback.textContent = "Download requested. Keep the local file private.";
            } catch (_) {
                if (feedback) feedback.textContent = "Download unavailable in this browser.";
            }
        });
        if (copy) copy.addEventListener("click", async () => {
            try {
                if (!globalThis.navigator?.clipboard?.writeText) throw new Error("Clipboard unavailable");
                await globalThis.navigator.clipboard.writeText(currentPlan());
                if (feedback) feedback.textContent = "Action plan copied. Share only with trusted recipients.";
            } catch (_) {
                if (feedback) feedback.textContent = "Clipboard unavailable or blocked. Use Download action plan instead.";
            }
        });
        root.dataset.initialized = "true";
        render();
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = { summarize, buildActionPlan, initialize };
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
