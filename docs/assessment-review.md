# Assessment review workspace

Open `/static/assessment-review.html` on the running SNMK server.

The workspace records manually reviewed assessment findings, assigns remediation, tracks review decisions and exports a JSON record of the session. It does not contact targets, run scans, or independently verify findings. Only enter authorized asset labels and redacted evidence references. The workspace does not persist records across reloads. Export the session before leaving and import the JSON to resume it.

Run the regression checks from the repository root:

```sh
node --test tests/assessment-review.test.cjs
```
