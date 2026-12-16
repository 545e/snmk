# Assessment review workspace

Open `/static/assessment-review.html` on the running SNMK server.

The workspace records manually reviewed assessment findings, assigns remediation, tracks review decisions and exports a JSON record of the session. It does not contact targets, run scans, or independently verify findings. Only enter authorized asset labels and redacted evidence references. The workspace does not persist records across reloads. Export the session before leaving and import the JSON to resume it.

Run the regression checks from the repository root:

```sh
node --test tests/assessment-review.test.cjs
```

## Mobile use

The review workspace uses a phone-friendly layout, 44px minimum touch controls, light and dark appearance based on device preference, and a dedicated web app manifest. Open the workspace in a supported mobile browser through your existing authorized SNMK deployment. If the browser offers Install or Add to Home Screen, use it to create a launcher. Availability depends on browser, icon and secure-origin requirements. The manifest is scoped to the review workspace, and this change does not expose the local server, modify authorization, or add remote assessment controls. There is no new service worker or offline data storage. Export review records before leaving; test on a real phone before relying on installation.

Run mobile asset checks from the repository root:

```sh
node --test tests/assessment-review-mobile.test.cjs
```

## Follow-up queues

Accepted findings can be assigned an owner and optional remediation deadline. Overdue counts use the current local calendar date and include only unresolved accepted findings with a due date before today. The unassigned count flags unresolved accepted findings with no owner. Search by title, asset label or owner and filter by review status or follow-up queue. Sort by reported severity or deadline. Older review exports without deadlines remain compatible. Counts reflect manually entered records, and the workspace does not assess targets or independently verify findings.
