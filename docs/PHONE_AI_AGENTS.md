# Mobile Intelligence AI Agents

The phone workflow runs 22 specialized agents. They are permission-bounded
steps, orchestrated by `PhoneIntelligenceService` and recorded by
`AgentTaskRunner` in `core/phone/agents.py`.

## Task record

Every execution stores: unique `task_id`, `lookup_id`, `agent_id`, agent name,
status (`RUNNING` / `COMPLETED` / `FAILED`), structured input and output JSON,
confidence when the step produces one, start/finish timestamps, duration in
milliseconds, and an error message. Records persist in `phone_agent_tasks`, so
they survive a frontend refresh and a backend restart. They are exposed at
`GET /api/phone/agents/status`.

## Permission boundaries

Each agent declares one boundary: `orchestration`, `consent_records`,
`local_validation`, `provider_registry`, `provider_results`, `storage`,
`analysis_only` or `read_only`. `AgentTaskRunner.run(..., granted_permission=...)`
refuses a step that asks for a capability its agent does not hold. No agent has
shell, secret or unrestricted network access; only provider-call steps receive
the provider client.

## The workforce

| Group | Agents |
|---|---|
| Orchestration | Chief Mobile Intelligence, Provider Selection, Cost Optimization |
| Authorization & privacy | Authorization, Privacy Protection |
| Validation | Number Validation |
| Telecom analysis | Telecom Intelligence, Carrier Analysis, Number Portability, SIM Security |
| Geography | Geographic Intelligence, GIS Mapping |
| Risk | Fraud Risk |
| Correlation | Data Correlation, Confidence Scoring |
| Operations | API Health, Monitoring, Database |
| Audit & repair | AI Code Audit, AI Auto-Fix |
| Output | Reporting, Independent Verification |

## Controls

- Timeouts: provider calls use `PHONE_LOOKUP_TIMEOUT`; the AI summary is capped
  at 20 seconds.
- Retries: bounded exponential backoff (`PHONE_LOOKUP_MAX_RETRIES`).
- Concurrency: `PHONE_MAX_CONCURRENT_REQUESTS` bounds provider calls.
- Human approval: high-risk indicators are surfaced with
  `PHONE_AI_REQUIRE_HIGH_RISK_APPROVAL`; auto-fix agents only propose.
- Cancellation: the UI aborts the in-flight lookup, and jobs can be cancelled
  through `POST /api/phone/jobs/{job_id}/cancel`.

## Scope note

These agents are registered in the phone module's own manifest and exposed at
`/api/phone/agents`. They are intentionally not added to the global executable
agent registry, which requires every registered agent to actually execute
end-to-end. Integrating them there would need real dispatch implementations
first.
