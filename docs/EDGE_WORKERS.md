# SNMK Edge Workers

SNMK runs as a hybrid platform: the cloud control plane (FastAPI + database)
dispatches structured jobs to dedicated edge workers that need local hardware
or network access (packet sensors, forensic workstations, GPU workers).

The **control plane is implemented in this repository**
(`core/edge_agents.py`, `web/edge_agent_api.py`). The agent daemon that runs
on the worker is deployment-specific and is not shipped here.

## Security model

| Property | Implementation |
|---|---|
| Enrolment | Requires `SNMK_EDGE_ENROLLMENT_TOKEN`; disabled and reported when unset |
| Worker identity | `edge_<12 hex>` id plus a random 32-byte secret |
| Secret storage | Encrypted with the credential vault; the plaintext is returned only once |
| Request auth | `Authorization: Bearer <secret>` + `X-Worker-Id` |
| Capabilities | Registered at enrolment; jobs are rejected for unregistered capabilities |
| Job integrity | HMAC-SHA256 signature over the canonical job envelope |
| Result integrity | HMAC-SHA256 signature over the canonical result |
| Revocation | Admin endpoint; revoked workers are rejected immediately |
| Presence | Heartbeat TTL (120 s); workers are `OFFLINE` without a recent heartbeat |
| Audit | Every enrol/auth/job action is recorded in `edge_audit_logs` |
| Execution | Jobs are structured JSON (tool id + parameters). There is no shell access |

## Flow

1. Admin sets `SNMK_EDGE_ENROLLMENT_TOKEN` on the control plane.
2. Worker: `POST /api/edge/enroll` with `{name, capabilities, enrollment_token, platform, version}`.
   The response contains `worker_id` and `worker_secret` **once**.
3. Worker: `POST /api/edge/heartbeat` (bearer auth) with optional health data.
4. Admin: `POST /api/edge/jobs` with `{worker_id, tool_id, parameters}`.
5. Worker: `GET /api/edge/jobs/next` claims a job and receives the signed envelope.
6. Worker verifies the envelope signature, executes locally, then
   `POST /api/edge/jobs/{job_id}/result` with `{result, signature}`.
7. Admin can `POST /api/edge/workers/{id}/revoke` at any time.

## Signatures

Both directions sign the same canonical payload:

```python
import hashlib, hmac, json

def canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)

def sign(secret, payload):
    return hmac.new(secret.encode(), canonical(payload).encode(), hashlib.sha256).hexdigest()
```

- **Job envelope**: sign the envelope object *without* its `signature` field.
- **Result upload**: sign the `result` object exactly as sent.

## Enrolment example

```bash
curl -s -X POST http://127.0.0.1:8000/api/edge/enroll \
  -H 'Content-Type: application/json' \
  -d '{"name":"lab-sensor-1","capabilities":["snort_pcap"],"enrollment_token":"<token>","platform":"linux"}'
```

## Constraints

- The API never exposes a remote shell.
- Payloads and results are size-limited (256 KB).
- Result signatures are verified before anything is stored.
- Revocation is immediate; there is no self-reactivation.
