# SNMK API Dependency Map

_Generated from the live FastAPI route table and the shipped JavaScript bundles._

## Summary

| Metric | Value |
|---|---|
| Backend routes | 554 |
| Frontend API calls | 287 |
| Matched calls | 287 |
| **Broken calls** | **0** |
| Routes without a frontend caller | 324 |

## Broken frontend calls

None - every frontend call resolves to a registered route.

## Matched calls (frontend to backend)

| File:Line | Call | Route(s) |
|---|---|---|
| app.js:304 | `/api/scans` | `GET /api/scans` |
| app.js:317 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:324 | `/api/scans` | `GET /api/scans` |
| app.js:410 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:466 | `/api/scans/${scanId}` | `GET /api/scans/{scan_id}` |
| app.js:575 | `/api/scans` | `GET /api/scans` |
| app.js:731 | `/api/scans/${scanId}` | `GET /api/scans/{scan_id}` |
| app.js:844 | `/api/ai-agents` | `GET /api/ai-agents` |
| app.js:924 | `/api/ai-agents/models-catalog` | `GET /api/ai-agents/models-catalog`, `GET /api/ai-agents/{agent_id}` |
| app.js:1068 | `/api/ai-agents/test-connection` | `GET /api/ai-agents/{agent_id}` |
| app.js:1134 | `/api/ai-agents/${encodeURIComponent(editId)}` | `GET /api/ai-agents/models-catalog`, `GET /api/ai-agents/usage`, `GET /api/ai-agents/fleet-status`, `GET /api/ai-agents/{agent_id}` |
| app.js:1141 | `/api/ai-agents` | `GET /api/ai-agents` |
| app.js:1190 | `/api/ai-agents` | `GET /api/ai-agents` |
| app.js:1191 | `/api/ai-agents/usage` | `GET /api/ai-agents/usage`, `GET /api/ai-agents/{agent_id}` |
| app.js:1292 | `/api/ai-agents/${encodeURIComponent(agent.id)}/set-default` | `POST /api/ai-agents/{agent_id}/set-default` |
| app.js:1305 | `/api/ai-agents/${encodeURIComponent(agent.id)}` | `GET /api/ai-agents/models-catalog`, `GET /api/ai-agents/usage`, `GET /api/ai-agents/fleet-status`, `GET /api/ai-agents/{agent_id}` |
| app.js:1331 | `/api/ai-agents/${encodeURIComponent(agentId)}/test` | `POST /api/ai-agents/{agent_id}/test` |
| app.js:1474 | `/api/copilot/chat` | `POST /api/copilot/chat` |
| app.js:1536 | `/api/copilot/curl-poc` | `POST /api/copilot/curl-poc` |
| app.js:1584 | `/api/copilot/defensive-patch` | `POST /api/copilot/defensive-patch` |
| app.js:1643 | `/api/copilot/scope-verification` | `POST /api/copilot/scope-verification` |
| app.js:1703 | `/api/agents/collaborate` | `GET /api/agents/{agent_id}` |
| app.js:2089 | `/api/findings/metrics` | `GET /api/findings/metrics`, `GET /api/findings/{finding_id}` |
| app.js:2153 | `/api/findings/metrics` | `GET /api/findings/metrics`, `GET /api/findings/{finding_id}` |
| app.js:2163 | `/api/assets?limit=1` | `GET /api/assets` |
| app.js:2722 | `/api/findings/${findingId}` | `GET /api/findings/metrics`, `GET /api/findings/export`, `GET /api/findings/{finding_id}` |
| app.js:2960 | `/api/findings/${vfCurrentDrawerFinding.id}/transition` | `POST /api/findings/{finding_id}/transition` |
| app.js:3020 | `/api/findings/${vfTargetFpFindingId}/false-positive` | `POST /api/findings/{finding_id}/false-positive` |
| app.js:3096 | `/api/scans` | `GET /api/scans` |
| app.js:3176 | `/api/reports/vulnerability-assessment/history?limit=50` | `GET /api/reports/vulnerability-assessment/history` |
| app.js:3183 | `/api/reports/archive?limit=50` | `GET /api/reports/archive` |
| app.js:3368 | `/api/reports/vulnerability-assessment/preview` | `POST /api/reports/vulnerability-assessment/preview`, `DELETE /api/reports/vulnerability-assessment/{report_id}` |
| app.js:3485 | `/api/reports/vulnerability-assessment/generate` | `POST /api/reports/vulnerability-assessment/generate`, `DELETE /api/reports/vulnerability-assessment/{report_id}` |
| app.js:3545 | `/api/reports/vulnerability-assessment/import/nessus` | `POST /api/reports/vulnerability-assessment/import/nessus` |
| app.js:3567 | `/api/reports/vulnerability-assessment/${encodeURIComponent(reportId)}` | `GET /api/reports/vulnerability-assessment/templates`, `GET /api/reports/vulnerability-assessment/types`, `GET /api/reports/vulnerability-assessment/history` |
| app.js:3580 | `/api/reports/archive/${encodeURIComponent(reportId)}` | `GET /api/reports/archive/{report_id}` |
| app.js:3780 | `/api/cyber/audit-logs?limit=50` | `GET /api/cyber/audit-logs` |
| app.js:3882 | `/api/scans/${currentScanId}/cancel` | `POST /api/scans/{scan_id}/cancel` |
| app.js:3894 | `/api/scans/${scanId}` | `GET /api/scans/{scan_id}` |
| app.js:3926 | `/api/settings` | `GET /api/settings` |
| app.js:3953 | `/api/settings` | `GET /api/settings` |
| app.js:3971 | `/api/plugins` | `GET /api/plugins` |
| app.js:4046 | `/api/plugins/${pluginId}/toggle?enabled=${isChecked}` | `POST /api/plugins/{plugin_id}/toggle` |
| app.js:4082 | `/api/plugins/${pluginId}/run` | `POST /api/plugins/{plugin_id}/run` |
| app.js:4156 | `/api/plugins/run` | `GET /api/plugins/{plugin_id}` |
| app.js:4282 | `/api/api-security/openapi/analyze` | `POST /api/api-security/openapi/analyze` |
| app.js:4336 | `/api/auto-fix/proposals` | `GET /api/auto-fix/proposals` |
| app.js:4380 | `/api/auto-fix/proposals` | `GET /api/auto-fix/proposals` |
| app.js:4399 | `/api/auto-fix/proposals/${encodeURIComponent(id)}/approve` | `POST /api/auto-fix/proposals/{proposal_id}/approve` |
| app.js:4415 | `/api/auto-fix/proposals/${encodeURIComponent(id)}/rollback` | `POST /api/auto-fix/proposals/{proposal_id}/rollback` |
| app.js:4446 | `/api/auth/login` | `POST /api/auth/login` |
| app.js:4499 | `/api/scans/${encodeURIComponent(scanId)}` | `GET /api/scans/{scan_id}` |
| app.js:4500 | `/api/reports/risk-heatmap?scan_id=${encodeURIComponent(scanId)}&limit=5000` | `GET /api/reports/risk-heatmap` |
| app.js:4501 | `/api/http-transactions?scan_id=${encodeURIComponent(scanId)}&limit=1` | `GET /api/http-transactions` |
| app.js:4502 | `/api/evidence?scan_id=${encodeURIComponent(scanId)}&limit=1` | `GET /api/evidence` |
| app.js:4548 | `/api/http-transactions?${params.toString()}` | `GET /api/http-transactions` |
| app.js:4583 | `/api/http-transactions/${encodeURIComponent(transactionId)}` | `GET /api/http-transactions/{transaction_id}` |
| app.js:4618 | `/api/evidence${query}` | `GET /api/evidence` |
| app.js:4647 | `/api/evidence/${encodeURIComponent(id)}` | `GET /api/evidence/{evidence_id}` |
| app.js:4677 | `/api/reports/risk-heatmap?limit=5000${scanParam}` | `GET /api/reports/risk-heatmap` |
| app.js:4730 | `/api/api-monitoring/failures?limit=20` | `GET /api/api-monitoring/failures` |
| app.js:4762 | `/api/api-monitoring/failures/${encodeURIComponent(failureId)}/replay` | `POST /api/api-monitoring/failures/{failure_id}/replay` |
| app.js:4792 | `/api/scans/${currentScanId}/defenses` | `GET /api/scans/{scan_id}/defenses` |
| app.js:4945 | `/api/forensics/samples` | `GET /api/forensics/samples` |
| app.js:5021 | `/api/forensics/analyze` | `POST /api/forensics/analyze` |
| app.js:5273 | `/api/scans/${currentScanId}/forensics` | `GET /api/scans/{scan_id}/forensics` |
| app.js:5379 | `/api/system/operator` | `GET /api/system/operator` |
| app.js:5555 | `/api/scans` | `GET /api/scans` |
| app.js:5587 | `/api/scans/` | `GET /api/scans` |
| app.js:5630 | `/api/scans/` | `GET /api/scans` |
| app.js:5631 | `/api/scans/` | `GET /api/scans` |
| app.js:5632 | `/api/scans/` | `GET /api/scans` |
| app.js:6365 | `/api/defense/generate` | `POST /api/defense/generate` |
| app.js:6551 | `/api/tools/dns` | `POST /api/tools/dns` |
| app.js:6588 | `/api/tools/headers` | `POST /api/tools/headers` |
| app.js:6634 | `/api/tools/ssl` | `POST /api/tools/ssl` |
| app.js:6678 | `/api/tools/probe` | `POST /api/tools/probe` |
| app.js:6706 | `/api/tools/hashes` | `POST /api/tools/hashes` |
| app.js:6729 | `/api/tools/jwt` | `POST /api/tools/jwt` |
| app.js:6768 | `/api/tools/crypto` | `POST /api/tools/crypto` |
| app.js:6792 | `/api/tools/subnet` | `POST /api/tools/subnet` |
| app.js:6820 | `/api/tools/revshell` | `POST /api/tools/revshell` |
| app.js:6874 | `/api/tools/subdomains` | `POST /api/tools/subdomains` |
| app.js:6989 | `/api/tools/js-scan` | `POST /api/tools/js-scan` |
| app.js:7010 | `/api/tools/js-scan` | `POST /api/tools/js-scan` |
| app.js:7257 | `/api/tools/subdomains` | `POST /api/tools/subdomains` |
| app.js:7434 | `/api/bounty/programs` | `GET /api/bounty/programs` |
| app.js:7549 | `/api/tools/waf-check` | `POST /api/tools/waf-check` |
| app.js:7666 | `/api/tools/scan-file` | `POST /api/tools/scan-file` |
| app.js:7740 | `/api/findings/${findingId}/triage` | `POST /api/findings/{finding_id}/triage` |
| app.js:7797 | `/api/tools/status` | `GET /api/tools/status` |
| app.js:7864 | `/api/tools/status` | `GET /api/tools/status` |
| app.js:7954 | `/api/tools/${toolId}/health-check` | `GET /api/tools/registry/{tool_id}`, `GET /api/tools/health/{tool_id}` |
| app.js:8014 | `/api/tools/reference` | `GET /api/tools/reference` |
| app.js:8158 | `/api/rea/status` | `GET /api/rea/status` |
| app.js:8272 | `/api/rea/upload-analyze` | `POST /api/rea/upload-analyze` |
| app.js:8277 | `/api/rea/analyze` | `POST /api/rea/analyze` |
| app.js:8392 | `/api/assets?limit=500` | `GET /api/assets` |
| app.js:8491 | `/api/scans` | `GET /api/scans` |
| app.js:8528 | `/api/assessments/compare` | `POST /api/assessments/compare` |
| app.js:8600 | `/api/datasets` | `GET /api/datasets` |
| app.js:8663 | `/api/datasets/upload` | `GET /api/datasets/{dataset_id}` |
| app.js:8695 | `/api/datasets/${id}` | `GET /api/datasets/{dataset_id}` |
| app.js:8705 | `/api/ai/hardware` | `GET /api/ai/hardware` |
| app.js:8729 | `/api/ai/training/start` | `POST /api/ai/training/start` |
| app.js:8756 | `/api/ai/training/jobs` | `GET /api/ai/training/jobs` |
| app.js:8800 | `/api/ai/evaluation/run` | `POST /api/ai/evaluation/run` |
| app.js:8844 | `/api/ai/redteam/test-cases` | `GET /api/ai/redteam/test-cases` |
| app.js:8890 | `/api/ai/redteam/run` | `POST /api/ai/redteam/run` |
| app.js:9009 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:9047 | `/api/cyber/export/generate` | `POST /api/cyber/export/generate` |
| app.js:9083 | `/api/cyber/export/history?limit=30` | `GET /api/cyber/export/history` |
| app.js:9122 | `/api/cyber/test/run` | `POST /api/cyber/test/run` |
| app.js:9191 | `/api/cyber/test/runs?limit=1` | `GET /api/cyber/test/runs` |
| app.js:9194 | `/api/cyber/test/runs/${runs[0].id}` | `GET /api/cyber/test/runs/{run_id}` |
| app.js:9220 | `/api/cyber/deploy/initiate` | `GET /api/cyber/deploy/{deployment_id}` |
| app.js:9241 | `/api/cyber/deploy/${currentActiveDeploymentId}/approve` | `POST /api/cyber/deploy/{deployment_id}/approve` |
| app.js:9257 | `/api/cyber/deploy/${currentActiveDeploymentId}/rollback` | `POST /api/cyber/deploy/{deployment_id}/rollback` |
| app.js:9313 | `/api/cyber/deploy/history?limit=20` | `GET /api/cyber/deploy/history`, `GET /api/cyber/deploy/{deployment_id}` |
| app.js:9345 | `/api/cyber/audit-logs?limit=50` | `GET /api/cyber/audit-logs` |
| app.js:9425 | `/api/agents` | `GET /api/agents` |
| app.js:11811 | `/api/agents?${cacheBuster}` | `GET /api/agents` |
| app.js:11812 | `/api/agents/summary?${cacheBuster}` | `GET /api/agents/summary`, `GET /api/agents/{agent_id}` |
| app.js:11873 | `/api/agents?${cacheBuster}` | `GET /api/agents` |
| app.js:11877 | `/api/agents/summary?${cacheBuster}` | `GET /api/agents/summary`, `GET /api/agents/{agent_id}` |
| app.js:12165 | `/api/ai/llm-status` | `GET /api/ai/llm-status` |
| app.js:12246 | `/api/agents/${encodeURIComponent(role)}/task` | `POST /api/agents/{agent_role}/task` |
| app.js:12337 | `/api/graph` | `GET /api/graph` |
| app.js:12338 | `/api/graph/exposed-assets` | `GET /api/graph/exposed-assets` |
| app.js:12339 | `/api/graph/shared-vulnerabilities` | `GET /api/graph/shared-vulnerabilities` |
| app.js:12435 | `/api/remediation/summary` | `GET /api/remediation/summary` |
| app.js:12463 | `/api/remediation/tickets` | `GET /api/remediation/tickets` |
| app.js:12565 | `/api/remediation/tickets/${encodeURIComponent(ticketId)}/retest` | `POST /api/remediation/tickets/{ticket_id}/retest` |
| app.js:12578 | `/api/remediation/tickets/${encodeURIComponent(ticketId)}/transition` | `POST /api/remediation/tickets/{ticket_id}/transition` |
| app.js:12601 | `/api/approvals` | `GET /api/approvals` |
| app.js:12695 | `/api/approvals/${encodeURIComponent(requestId)}/decide` | `POST /api/approvals/{request_id}/decide` |
| app.js:12720 | `/api/easm/drift` | `GET /api/easm/drift` |
| app.js:12787 | `/api/cyber/audit/logs?limit=8` | `GET /api/cyber/audit/logs` |
| app.js:12835 | `/api/health/diagnostics` | `GET /api/health/diagnostics` |
| app.js:13123 | `/api/waf/overview` | `GET /api/waf/overview` |
| app.js:13151 | `/api/waf/modsecurity/analyze` | `POST /api/waf/modsecurity/analyze` |
| app.js:13175 | `/api/infrastructure/security` | `GET /api/infrastructure/security` |
| app.js:13201 | `/api/infrastructure/snapshot` | `POST /api/infrastructure/snapshot` |
| app.js:13219 | `/api/integrations` | `GET /api/integrations` |
| app.js:13220 | `/api/integrations/providers` | `GET /api/integrations/providers`, `GET /api/integrations/{integration_id}` |
| app.js:13251 | `/api/integrations/health-center` | `GET /api/integrations/health-center`, `GET /api/integrations/{integration_id}` |
| app.js:13371 | `/api/integrations/${id}/test` | `POST /api/integrations/{integration_id}/test` |
| app.js:13387 | `/api/integrations/${id}/toggle?enabled=${!currentEnabled}` | `POST /api/integrations/{integration_id}/toggle` |
| app.js:13397 | `/api/integrations/${id}` | `GET /api/integrations/providers`, `GET /api/integrations/summary`, `GET /api/integrations/health-center`, `GET /api/integrations/{integration_id}` |
| app.js:13495 | `/api/integrations` | `GET /api/integrations` |
| app.js:13522 | `/api/ai/models` | `GET /api/ai/models` |
| app.js:13575 | `/api/ai/models/${id}/test` | `POST /api/ai/models/{model_id}/test` |
| app.js:13586 | `/api/ai/models/${id}/default` | `POST /api/ai/models/{model_id}/default` |
| app.js:13596 | `/api/ai/models/${id}` | `GET /api/ai/models/catalog`, `GET /api/ai/models/{model_id}` |
| app.js:13608 | `/api/ai/models/catalog` | `GET /api/ai/models/catalog`, `GET /api/ai/models/{model_id}` |
| app.js:13685 | `/api/ai/models` | `GET /api/ai/models` |
| app.js:13711 | `/api/integrations/summary` | `GET /api/integrations/summary`, `GET /api/integrations/{integration_id}` |
| app.js:13724 | `/api/scope` | `GET /api/scope` |
| app.js:13741 | `/api/system/status` | `GET /api/system/status` |
| app.js:13781 | `/api/ai/redteam/run` | `POST /api/ai/redteam/run` |
| app.js:13816 | `/api/ai/redteam/run` | `POST /api/ai/redteam/run` |
| app.js:13897 | `/api/ai/redteam/runs` | `GET /api/ai/redteam/runs` |
| app.js:13930 | `/api/automation/workflows` | `GET /api/automation/workflows` |
| app.js:14020 | `/api/automation/workflows/${encodeURIComponent(wfId)}/run` | `POST /api/automation/workflows/{wf_id}/run` |
| app.js:14079 | `/api/automation/workflows/${encodeURIComponent(wfId)}/duplicate` | `POST /api/automation/workflows/{wf_id}/duplicate` |
| app.js:14090 | `/api/automation/workflows/${encodeURIComponent(wfId)}/toggle` | `POST /api/automation/workflows/{wf_id}/toggle` |
| app.js:14098 | `/api/automation/workflows/${encodeURIComponent(wfId)}` | `GET /api/automation/workflows/{wf_id}` |
| app.js:14107 | `/api/automation/executions` | `GET /api/automation/executions` |
| app.js:14141 | `/api/automation/executions/${encodeURIComponent(execId)}` | `GET /api/automation/executions/{exec_id}` |
| app.js:14159 | `/api/automation/workflows` | `GET /api/automation/workflows` |
| app.js:14198 | `/api/scans` | `GET /api/scans` |
| app.js:14224 | `/api/cyber/deploy/latest/acceptance-checklist` | `GET /api/cyber/deploy/{deployment_id}/acceptance-checklist`, `GET /api/cyber/deploy/latest/acceptance-checklist` |
| app.js:14277 | `/api/cyber/deploy/initiate` | `GET /api/cyber/deploy/{deployment_id}` |
| app.js:14294 | `/api/cyber/test/runs` | `GET /api/cyber/test/runs` |
| app.js:14321 | `/api/cyber/test/run` | `POST /api/cyber/test/run` |
| app.js:14543 | `/api/findings?paged=true&limit=200&offset=0` | `GET /api/findings` |
| app.js:14616 | `/api/scans/` | `GET /api/scans` |
| app.js:14617 | `/api/scans/` | `GET /api/scans` |
| app.js:14752 | `/api/tools/update-all` | `POST /api/tools/update-all` |
| app.js:14877 | `/api/scans/${encId}` | `GET /api/scans/{scan_id}` |
| app.js:14897 | `/api/scans/${encId}/findings` | `GET /api/scans/{scan_id}/findings` |
| app.js:14959 | `/api/scans/${encId}/logs?limit=40` | `GET /api/scans/{scan_id}/logs` |
| app.js:15148 | `/api/findings/metrics` | `GET /api/findings/metrics`, `GET /api/findings/{finding_id}` |
| app.js:15436 | `/api/scope` | `GET /api/scope` |
| app.js:15542 | `/api/posture` | `GET /api/posture` |
| app.js:15591 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:15643 | `/api/tools/all-tools/inventory` | `GET /api/tools/all-tools/inventory` |
| app.js:15746 | `/api/tools/run-all` | `POST /api/tools/run-all` |
| app.js:15763 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:15770 | `/api/tools/run-all` | `POST /api/tools/run-all` |
| app.js:16088 | `/api/tools/run/${toolKey}` | `POST /api/tools/{tool_id}/health-check`, `POST /api/tools/run/{tool_id}`, `POST /api/tools/{tool_id}/execute`, `POST /api/tools/{tool_id}/update` |
| app.js:16175 | `/api/kill-chain/overview` | `GET /api/kill-chain/overview` |
| app.js:16366 | `/api/kill-chain/stages/${stageId}` | `GET /api/kill-chain/stages/{stage_id}` |
| app.js:16448 | `/api/kill-chain/findings?limit=250` | `GET /api/kill-chain/findings` |
| app.js:16545 | `/api/kill-chain/intelligence` | `GET /api/kill-chain/intelligence` |
| app.js:16612 | `/api/kill-chain/intelligence/lookup` | `POST /api/kill-chain/intelligence/lookup` |
| app.js:16648 | `/api/kill-chain/controls` | `GET /api/kill-chain/controls` |
| app.js:16740 | `/api/kill-chain/timeline` | `GET /api/kill-chain/timeline` |
| app.js:16785 | `/api/kill-chain/evidence?limit=150` | `GET /api/kill-chain/evidence` |
| app.js:16842 | `/api/kill-chain/evidence` | `GET /api/kill-chain/evidence` |

## Routes without a frontend caller

- `DELETE /api/ai-agents/{agent_id}`
- `DELETE /api/ai/models/{model_id}`
- `DELETE /api/ai/rag/documents/{doc_id}`
- `DELETE /api/automation/workflows/{wf_id}`
- `DELETE /api/datasets/{dataset_id}`
- `DELETE /api/integrations/{integration_id}`
- `DELETE /api/metadata/{analysis_id}`
- `DELETE /api/plugins/{plugin_id}`
- `DELETE /api/scans/{scan_id}`
- `DELETE /api/v1/assessments/{scan_id}`
- `DELETE /api/v1/integrations/{integration_id}`
- `GET /`
- `GET /.well-known/security.txt`
- `GET /api/agents/tasks`
- `GET /api/ai/evaluation/results`
- `GET /api/ai/memory/{session_id}`
- `GET /api/ai/rag/documents`
- `GET /api/ai/status`
- `GET /api/ai/training/jobs/{job_id}`
- `GET /api/alerts`
- `GET /api/api-monitoring/failures/{failure_id}`
- `GET /api/api-security/owasp-top10`
- `GET /api/assessments/{assessment_id}/comparisons`
- `GET /api/assets/export`
- `GET /api/auth/mfa/status`
- `GET /api/auth/status`
- `GET /api/auto-fix/proposals/{proposal_id}`
- `GET /api/client-config.js`
- `GET /api/cloud-security/assets`
- `GET /api/container-security/assets`
- `GET /api/context`
- `GET /api/crawler/results/{crawl_id}`
- `GET /api/crew/history`
- `GET /api/crew/roles`
- `GET /api/crew/tasks/{task_id}`
- `GET /api/cyber/antivirus/status`
- `GET /api/cyber/deploy/{deployment_id}/acceptance-checklist/export`
- `GET /api/cyber/export/download/{export_id}`
- `GET /api/database/mysql/health`
- `GET /api/database/status`
- `GET /api/datasets/{dataset_id}/records`
- `GET /api/detection-rules`
- `GET /api/dev-tools/{tool_id}`
- `GET /api/enterprise/approval-gates`
- `GET /api/enterprise/drift`
- `GET /api/enterprise/remediation/tickets`
- `GET /api/findings/{finding_id}/evidence`
- `GET /api/findings/{finding_id}/history`
- `GET /api/forensics/autopsy/modules`
- `GET /api/forensics/cases/{case_id}/report`
- `GET /api/forensics/photorec/browse`
- `GET /api/forensics/recovered-files/{file_id}`
- `GET /api/governance/compliance-matrix`
- `GET /api/health`
- `GET /api/health/dependencies`
- `GET /api/health/live`
- `GET /api/health/ready`
- `GET /api/healthz`
- `GET /api/incidents`
- `GET /api/incidents/{incident_id}`
- `GET /api/infrastructure/inventory`
- `GET /api/kill-chain/findings/{finding_id}`
- `GET /api/kill-chain/health`
- `GET /api/kill-chain/reports/{report_id}/download`
- `GET /api/kill-chain/stages`
- `GET /api/metadata/{analysis_id}/export/csv`
- `GET /api/metadata/{analysis_id}/export/html`
- `GET /api/metadata/{analysis_id}/export/json`
- `GET /api/metrics`
- `GET /api/mysql/metrics`
- `GET /api/network/asn`
- `GET /api/network/bgp`
- `GET /api/network/capture/packets`
- `GET /api/network/capture/status`
- `GET /api/network/geolocation`
- `GET /api/network/ip-intelligence`
- `GET /api/network/isp`
- `GET /api/network/local-info`
- `GET /api/network/overview`
- `GET /api/network/public-ip`
- `GET /api/network/report/{report_id}/download`
- `GET /api/network/reports`
- `GET /api/network/speed-test/history`
- `GET /api/persistence/status`
- `GET /api/plugins/overview`
- `GET /api/plugins/owasp-matrix`
- `GET /api/plugins/{plugin_id}/health`
- `GET /api/plugins/{plugin_id}/history`
- `GET /api/plugins/{plugin_id}/logs`
- `GET /api/projects`
- `GET /api/rea/jobs/{job_id}`
- `GET /api/ready`
- `GET /api/remediation/tickets/{ticket_id}`
- `GET /api/reports/export`
- `GET /api/reports/risk-summary`
- `GET /api/reports/templates`
- `GET /api/reports/vulnerability-assessment/{report_id}/download`
- `GET /api/reports/vulnerability-assessment/{report_id}/status`
- `GET /api/reports/vulnerability/{report_type}`
- `GET /api/scans/{scan_id}/port-report`
- `GET /api/scans/{scan_id}/ports`
- `GET /api/scans/{scan_id}/report`
- `GET /api/scans/{scan_id}/reports`
- `GET /api/scans/{scan_id}/results`
- `GET /api/scans/{scan_id}/services`
- `GET /api/scans/{scan_id}/tools`
- `GET /api/security-events`
- `GET /api/subdomains`
- `GET /api/subdomains/{scan_id}`
- `GET /api/system/tools/health`
- `GET /api/threat-intel/iocs`
- `GET /api/tools/dependencies`
- `GET /api/tools/install/logs`
- `GET /api/tools/registry`
- `GET /api/universal-scanner/scans/{scan_id}/findings`
- `GET /api/universal-scanner/scans/{scan_id}/report`
- `GET /api/v1/ai/agents`
- `GET /api/v1/ai/agents/summary`
- `GET /api/v1/ai/agents/{agent_id}`
- `GET /api/v1/ai/automation/rules`
- `GET /api/v1/ai/models`
- `GET /api/v1/ai/models/status`
- `GET /api/v1/ai/providers`
- `GET /api/v1/approvals`
- `GET /api/v1/approvals/pending`
- `GET /api/v1/assessments`
- `GET /api/v1/assessments/{scan_id}`
- `GET /api/v1/assessments/{scan_id}/findings`
- `GET /api/v1/assessments/{scan_id}/logs`
- `GET /api/v1/assets`
- `GET /api/v1/assets/cloud`
- `GET /api/v1/assets/containers`
- `GET /api/v1/assets/exposed`
- `GET /api/v1/audit/compliance`
- `GET /api/v1/audit/logs`
- `GET /api/v1/auth/session`
- `GET /api/v1/auth/status`
- `GET /api/v1/correlation/incidents`
- `GET /api/v1/correlation/incidents/{incident_id}`
- `GET /api/v1/correlation/metrics`
- `GET /api/v1/crypto/health`
- `GET /api/v1/dashboard/metrics`
- `GET /api/v1/dashboard/summary`
- `GET /api/v1/easm/drift`
- `GET /api/v1/easm/graph`
- `GET /api/v1/exports/formats`
- `GET /api/v1/findings`
- `GET /api/v1/findings/{finding_id}`
- `GET /api/v1/flags`
- `GET /api/v1/flags/catalog`
- ... and 174 more (API/CLI/agent consumers)
