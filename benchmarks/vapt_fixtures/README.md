# VAPT benchmark fixtures

Ground truth for the detection-accuracy benchmark. Run:

```
python benchmarks/vapt_benchmark.py [--class <name>] [--json results.json]
```

Each case folder holds `label.json` (ground truth - read only by the harness, never by
the detector) plus its input files. `expected` is one of `detected`, `not_detected`,
`inconclusive`.

## Coverage (honest)

| Class | Detector wired | Cases |
|---|---|---|
| sqli | `core.sqli_engine.SQLiEngine.detect_db_engine` | 4 |
| xss | `core.injection_suite.InjectionSuite.audit_xss` against a localhost fixture server | 4 |
| ssrf | `core.scope_policy.scope_policy.validate_target` (resolved IPs supplied, no DNS) | 4 |
| path_traversal | `core.app_security.safe_resolve_path` | 4 |
| command_injection | none yet | NOT TESTED |
| secrets | `core.js_intelligence.JavaScriptSecretScanner` | 4 |
| dependencies | needs advisory sources / external tools | NOT TESTED |
| idor | needs a live application with multiple accounts | NOT TESTED |
| authentication | needs a live application | NOT TESTED |
| network | `core.nmap_scan_engine.parse_nmap_xml` (port-state preservation) | 4 |

Latest overall result: TP=6 FP=0 TN=12 FN=0, precision=1.0, recall=1.0, 6 inconclusive
counted separately (see the audit ledger for the exact date and commit).

The NOT TESTED classes are deliberately absent instead of being filled with fixtures
that would only look like coverage. They require a live application, multiple
accounts or external advisory data.
