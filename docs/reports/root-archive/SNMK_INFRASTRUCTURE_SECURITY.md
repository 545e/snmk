# SNMK Infrastructure Security

**Modules:** `core/infrastructure_security.py` · `web/infrastructure_api.py`
**Tests:** `tests/test_infrastructure_security.py` (11 passing)

## Scope

Read-only inventory and exposure assessment of the host running SNMK.
Nothing on the host is modified.

## Inventory

- Hostname, OS and release, architecture, Python version.
- CPU count, memory total/percent, disk total/percent.
- Network interfaces with IPv4/IPv6 addresses.
- Every listening TCP/UDP socket with its bound address, port and PID.
- Host firewall state (`ON`, `OFF`, `UNKNOWN`).

## Exposure checks

| Check | Severity |
|---|---|
| Risky service reachable on a wildcard address (SMB 445, VNC 5900, Redis 6379, MongoDB 27017, …) | HIGH/MEDIUM as catalogued |
| Same service bound to loopback only | LOW |
| Arbitrary service bound to all interfaces | LOW |
| Host firewall disabled | HIGH |
| Disk or memory usage ≥ 90% | MEDIUM |

Findings are deduplicated (dual-stack sockets are reported once per issue) and
collector failures are recorded in `summary.errors`, never hidden.

## Drift monitoring

`POST /api/infrastructure/snapshot` stores the inventory in `scan_results`
(`infrastructure` / `latest_snapshot`) and compares it with the previous one:
new ports, removed ports, new addresses, removed addresses.

## API

| Endpoint | Role | Purpose |
|---|---|---|
| `GET /api/infrastructure/inventory` | admin/operator | Host inventory |
| `GET /api/infrastructure/security` | admin/operator | Inventory + findings |
| `POST /api/infrastructure/snapshot` | admin/operator | Persist snapshot + drift |

## Live evidence (Windows 11 host)

```
host: krishna Windows 11 · firewall: ON · listeners: 35
findings: 27 -> LOW 25, HIGH 2 (SMB 445 bound to all interfaces)
errors: []
```

## Limitations

- Package-level vulnerability data is not assessed here (use Trivy/OSV).
- OpenVAS/Lynis/Nessus integration is not configured on this host.
- Firewall reads are best-effort and may return `UNKNOWN` without privileges.
