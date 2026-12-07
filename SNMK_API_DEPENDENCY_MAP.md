# SNMK API Dependency Map

_Generated from the live FastAPI route table and the shipped JavaScript bundles._

## Summary

| Metric | Value |
|---|---|
| Backend routes | 512 |
| Frontend API calls | 254 |
| Matched calls | 254 |
| **Broken calls** | **0** |
| Routes without a frontend caller | 312 |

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
| app.js:2088 | `/api/findings/metrics` | `GET /api/findings/metrics`, `GET /api/findings/{finding_id}` |
| app.js:2152 | `/api/findings/metrics` | `GET /api/findings/metrics`, `GET /api/findings/{finding_id}` |
| app.js:2162 | `/api/assets?limit=1` | `GET /api/assets` |
| app.js:2721 | `/api/findings/${findingId}` | `GET /api/findings/metrics`, `GET /api/findings/export`, `GET /api/findings/{finding_id}` |
| app.js:2923 | `/api/findings/${vfCurrentDrawerFinding.id}/transition` | `POST /api/findings/{finding_id}/transition` |
| app.js:2983 | `/api/findings/${vfTargetFpFindingId}/false-positive` | `POST /api/findings/{finding_id}/false-positive` |
| app.js:3059 | `/api/scans` | `GET /api/scans` |
| app.js:3138 | `/api/reports/vulnerability-assessment/history?limit=50` | `GET /api/reports/vulnerability-assessment/history` |
| app.js:3145 | `/api/reports/archive?limit=50` | `GET /api/reports/archive` |
| app.js:3329 | `/api/reports/vulnerability-assessment/preview` | `POST /api/reports/vulnerability-assessment/preview`, `DELETE /api/reports/vulnerability-assessment/{report_id}` |
| app.js:3446 | `/api/reports/vulnerability-assessment/generate` | `POST /api/reports/vulnerability-assessment/generate`, `DELETE /api/reports/vulnerability-assessment/{report_id}` |
| app.js:3506 | `/api/reports/vulnerability-assessment/import/nessus` | `POST /api/reports/vulnerability-assessment/import/nessus` |
| app.js:3528 | `/api/reports/vulnerability-assessment/${encodeURIComponent(reportId)}` | `GET /api/reports/vulnerability-assessment/templates`, `GET /api/reports/vulnerability-assessment/types`, `GET /api/reports/vulnerability-assessment/history` |
| app.js:3541 | `/api/reports/archive/${encodeURIComponent(reportId)}` | `GET /api/reports/archive/{report_id}` |
| app.js:3741 | `/api/cyber/audit-logs?limit=50` | `GET /api/cyber/audit-logs` |
| app.js:3843 | `/api/scans/${currentScanId}/cancel` | `POST /api/scans/{scan_id}/cancel` |
| app.js:3855 | `/api/scans/${scanId}` | `GET /api/scans/{scan_id}` |
| app.js:3887 | `/api/settings` | `GET /api/settings` |
| app.js:3914 | `/api/settings` | `GET /api/settings` |
| app.js:3932 | `/api/plugins` | `GET /api/plugins` |
| app.js:4007 | `/api/plugins/${pluginId}/toggle?enabled=${isChecked}` | `POST /api/plugins/{plugin_id}/toggle` |
| app.js:4043 | `/api/plugins/${pluginId}/run` | `POST /api/plugins/{plugin_id}/run` |
| app.js:4117 | `/api/plugins/run` | `GET /api/plugins/{plugin_id}` |
| app.js:4235 | `/api/scans/${currentScanId}/defenses` | `GET /api/scans/{scan_id}/defenses` |
| app.js:4388 | `/api/forensics/samples` | `GET /api/forensics/samples` |
| app.js:4464 | `/api/forensics/analyze` | `POST /api/forensics/analyze` |
| app.js:4716 | `/api/scans/${currentScanId}/forensics` | `GET /api/scans/{scan_id}/forensics` |
| app.js:4822 | `/api/system/operator` | `GET /api/system/operator` |
| app.js:4998 | `/api/scans` | `GET /api/scans` |
| app.js:5030 | `/api/scans/` | `GET /api/scans` |
| app.js:5073 | `/api/scans/` | `GET /api/scans` |
| app.js:5074 | `/api/scans/` | `GET /api/scans` |
| app.js:5075 | `/api/scans/` | `GET /api/scans` |
| app.js:5808 | `/api/defense/generate` | `POST /api/defense/generate` |
| app.js:5994 | `/api/tools/dns` | `POST /api/tools/dns` |
| app.js:6031 | `/api/tools/headers` | `POST /api/tools/headers` |
| app.js:6077 | `/api/tools/ssl` | `POST /api/tools/ssl` |
| app.js:6121 | `/api/tools/probe` | `POST /api/tools/probe` |
| app.js:6149 | `/api/tools/hashes` | `POST /api/tools/hashes` |
| app.js:6172 | `/api/tools/jwt` | `POST /api/tools/jwt` |
| app.js:6211 | `/api/tools/crypto` | `POST /api/tools/crypto` |
| app.js:6235 | `/api/tools/subnet` | `POST /api/tools/subnet` |
| app.js:6263 | `/api/tools/revshell` | `POST /api/tools/revshell` |
| app.js:6317 | `/api/tools/subdomains` | `POST /api/tools/subdomains` |
| app.js:6432 | `/api/tools/js-scan` | `POST /api/tools/js-scan` |
| app.js:6453 | `/api/tools/js-scan` | `POST /api/tools/js-scan` |
| app.js:6700 | `/api/tools/subdomains` | `POST /api/tools/subdomains` |
| app.js:6877 | `/api/bounty/programs` | `GET /api/bounty/programs` |
| app.js:6992 | `/api/tools/waf-check` | `POST /api/tools/waf-check` |
| app.js:7109 | `/api/tools/scan-file` | `POST /api/tools/scan-file` |
| app.js:7183 | `/api/findings/${findingId}/triage` | `POST /api/findings/{finding_id}/triage` |
| app.js:7240 | `/api/tools/status` | `GET /api/tools/status` |
| app.js:7307 | `/api/tools/status` | `GET /api/tools/status` |
| app.js:7397 | `/api/tools/${toolId}/health-check` | `GET /api/tools/registry/{tool_id}`, `GET /api/tools/health/{tool_id}` |
| app.js:7457 | `/api/tools/reference` | `GET /api/tools/reference` |
| app.js:7601 | `/api/rea/status` | `GET /api/rea/status` |
| app.js:7715 | `/api/rea/upload-analyze` | `POST /api/rea/upload-analyze` |
| app.js:7720 | `/api/rea/analyze` | `POST /api/rea/analyze` |
| app.js:7835 | `/api/assets?limit=500` | `GET /api/assets` |
| app.js:7934 | `/api/scans` | `GET /api/scans` |
| app.js:7964 | `/api/scans/compare` | `GET /api/scans/{scan_id}` |
| app.js:8027 | `/api/datasets` | `GET /api/datasets` |
| app.js:8090 | `/api/datasets/upload` | `GET /api/datasets/{dataset_id}` |
| app.js:8122 | `/api/datasets/${id}` | `GET /api/datasets/{dataset_id}` |
| app.js:8132 | `/api/ai/hardware` | `GET /api/ai/hardware` |
| app.js:8156 | `/api/ai/training/start` | `POST /api/ai/training/start` |
| app.js:8183 | `/api/ai/training/jobs` | `GET /api/ai/training/jobs` |
| app.js:8227 | `/api/ai/evaluation/run` | `POST /api/ai/evaluation/run` |
| app.js:8271 | `/api/ai/redteam/test-cases` | `GET /api/ai/redteam/test-cases` |
| app.js:8317 | `/api/ai/redteam/run` | `POST /api/ai/redteam/run` |
| app.js:8436 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:8474 | `/api/cyber/export/generate` | `POST /api/cyber/export/generate` |
| app.js:8510 | `/api/cyber/export/history?limit=30` | `GET /api/cyber/export/history` |
| app.js:8549 | `/api/cyber/test/run` | `POST /api/cyber/test/run` |
| app.js:8618 | `/api/cyber/test/runs?limit=1` | `GET /api/cyber/test/runs` |
| app.js:8621 | `/api/cyber/test/runs/${runs[0].id}` | `GET /api/cyber/test/runs/{run_id}` |
| app.js:8647 | `/api/cyber/deploy/initiate` | `GET /api/cyber/deploy/{deployment_id}` |
| app.js:8668 | `/api/cyber/deploy/${currentActiveDeploymentId}/approve` | `POST /api/cyber/deploy/{deployment_id}/approve` |
| app.js:8684 | `/api/cyber/deploy/${currentActiveDeploymentId}/rollback` | `POST /api/cyber/deploy/{deployment_id}/rollback` |
| app.js:8740 | `/api/cyber/deploy/history?limit=20` | `GET /api/cyber/deploy/history`, `GET /api/cyber/deploy/{deployment_id}` |
| app.js:8772 | `/api/cyber/audit-logs?limit=50` | `GET /api/cyber/audit-logs` |
| app.js:8852 | `/api/agents` | `GET /api/agents` |
| app.js:11238 | `/api/agents?${cacheBuster}` | `GET /api/agents` |
| app.js:11239 | `/api/agents/summary?${cacheBuster}` | `GET /api/agents/summary`, `GET /api/agents/{agent_id}` |
| app.js:11300 | `/api/agents?${cacheBuster}` | `GET /api/agents` |
| app.js:11304 | `/api/agents/summary?${cacheBuster}` | `GET /api/agents/summary`, `GET /api/agents/{agent_id}` |
| app.js:11592 | `/api/ai/llm-status` | `GET /api/ai/llm-status` |
| app.js:11673 | `/api/agents/${encodeURIComponent(role)}/task` | `POST /api/agents/{agent_role}/task` |
| app.js:11764 | `/api/graph` | `GET /api/graph` |
| app.js:11765 | `/api/graph/exposed-assets` | `GET /api/graph/exposed-assets` |
| app.js:11766 | `/api/graph/shared-vulnerabilities` | `GET /api/graph/shared-vulnerabilities` |
| app.js:11868 | `/api/remediation/tickets` | `GET /api/remediation/tickets` |
| app.js:11970 | `/api/remediation/tickets/${encodeURIComponent(ticketId)}/retest` | `POST /api/remediation/tickets/{ticket_id}/retest` |
| app.js:11983 | `/api/remediation/tickets/${encodeURIComponent(ticketId)}/transition` | `POST /api/remediation/tickets/{ticket_id}/transition` |
| app.js:12006 | `/api/approvals` | `GET /api/approvals` |
| app.js:12100 | `/api/approvals/${encodeURIComponent(requestId)}/decide` | `POST /api/approvals/{request_id}/decide` |
| app.js:12125 | `/api/easm/drift` | `GET /api/easm/drift` |
| app.js:12192 | `/api/cyber/audit/logs?limit=8` | `GET /api/cyber/audit/logs` |
| app.js:12240 | `/api/health/diagnostics` | `GET /api/health/diagnostics` |
| app.js:12512 | `/api/integrations` | `GET /api/integrations` |
| app.js:12513 | `/api/integrations/providers` | `GET /api/integrations/providers`, `GET /api/integrations/{integration_id}` |
| app.js:12544 | `/api/integrations/health-center` | `GET /api/integrations/health-center`, `GET /api/integrations/{integration_id}` |
| app.js:12664 | `/api/integrations/${id}/test` | `POST /api/integrations/{integration_id}/test` |
| app.js:12680 | `/api/integrations/${id}/toggle?enabled=${!currentEnabled}` | `POST /api/integrations/{integration_id}/toggle` |
| app.js:12690 | `/api/integrations/${id}` | `GET /api/integrations/providers`, `GET /api/integrations/summary`, `GET /api/integrations/health-center`, `GET /api/integrations/{integration_id}` |
| app.js:12788 | `/api/integrations` | `GET /api/integrations` |
| app.js:12815 | `/api/ai/models` | `GET /api/ai/models` |
| app.js:12868 | `/api/ai/models/${id}/test` | `POST /api/ai/models/{model_id}/test` |
| app.js:12879 | `/api/ai/models/${id}/default` | `POST /api/ai/models/{model_id}/default` |
| app.js:12889 | `/api/ai/models/${id}` | `GET /api/ai/models/catalog`, `GET /api/ai/models/{model_id}` |
| app.js:12901 | `/api/ai/models/catalog` | `GET /api/ai/models/catalog`, `GET /api/ai/models/{model_id}` |
| app.js:12978 | `/api/ai/models` | `GET /api/ai/models` |
| app.js:13004 | `/api/integrations/summary` | `GET /api/integrations/summary`, `GET /api/integrations/{integration_id}` |
| app.js:13017 | `/api/scope` | `GET /api/scope` |
| app.js:13034 | `/api/system/status` | `GET /api/system/status` |
| app.js:13074 | `/api/ai/redteam/run` | `POST /api/ai/redteam/run` |
| app.js:13109 | `/api/ai/redteam/run` | `POST /api/ai/redteam/run` |
| app.js:13190 | `/api/ai/redteam/runs` | `GET /api/ai/redteam/runs` |
| app.js:13223 | `/api/automation/workflows` | `GET /api/automation/workflows` |
| app.js:13313 | `/api/automation/workflows/${encodeURIComponent(wfId)}/run` | `POST /api/automation/workflows/{wf_id}/run` |
| app.js:13372 | `/api/automation/workflows/${encodeURIComponent(wfId)}/duplicate` | `POST /api/automation/workflows/{wf_id}/duplicate` |
| app.js:13383 | `/api/automation/workflows/${encodeURIComponent(wfId)}/toggle` | `POST /api/automation/workflows/{wf_id}/toggle` |
| app.js:13391 | `/api/automation/workflows/${encodeURIComponent(wfId)}` | `GET /api/automation/workflows/{wf_id}` |
| app.js:13400 | `/api/automation/executions` | `GET /api/automation/executions` |
| app.js:13434 | `/api/automation/executions/${encodeURIComponent(execId)}` | `GET /api/automation/executions/{exec_id}` |
| app.js:13452 | `/api/automation/workflows` | `GET /api/automation/workflows` |
| app.js:13491 | `/api/scans` | `GET /api/scans` |
| app.js:13517 | `/api/cyber/deploy/latest/acceptance-checklist` | `GET /api/cyber/deploy/{deployment_id}/acceptance-checklist`, `GET /api/cyber/deploy/latest/acceptance-checklist` |
| app.js:13570 | `/api/cyber/deploy/initiate` | `GET /api/cyber/deploy/{deployment_id}` |
| app.js:13587 | `/api/cyber/test/runs` | `GET /api/cyber/test/runs` |
| app.js:13614 | `/api/cyber/test/run` | `POST /api/cyber/test/run` |
| app.js:13836 | `/api/findings?paged=true&limit=200&offset=0` | `GET /api/findings` |
| app.js:13909 | `/api/scans/` | `GET /api/scans` |
| app.js:13910 | `/api/scans/` | `GET /api/scans` |
| app.js:14045 | `/api/tools/update-all` | `POST /api/tools/update-all` |
| app.js:14170 | `/api/scans/${encId}` | `GET /api/scans/{scan_id}` |
| app.js:14190 | `/api/scans/${encId}/findings` | `GET /api/scans/{scan_id}/findings` |
| app.js:14252 | `/api/scans/${encId}/logs?limit=40` | `GET /api/scans/{scan_id}/logs` |
| app.js:14718 | `/api/scope` | `GET /api/scope` |
| app.js:14824 | `/api/posture` | `GET /api/posture` |
| app.js:14873 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:14925 | `/api/tools/all-tools/inventory` | `GET /api/tools/all-tools/inventory` |
| app.js:15028 | `/api/tools/run-all` | `POST /api/tools/run-all` |
| app.js:15045 | `/api/scope/targets` | `GET /api/scope/targets` |
| app.js:15052 | `/api/tools/run-all` | `POST /api/tools/run-all` |
| app.js:15370 | `/api/tools/run/${toolKey}` | `POST /api/tools/{tool_id}/health-check`, `POST /api/tools/run/{tool_id}`, `POST /api/tools/{tool_id}/execute`, `POST /api/tools/{tool_id}/update` |
| app.js:15457 | `/api/kill-chain/overview` | `GET /api/kill-chain/overview` |
| app.js:15648 | `/api/kill-chain/stages/${stageId}` | `GET /api/kill-chain/stages/{stage_id}` |
| app.js:15730 | `/api/kill-chain/findings?limit=250` | `GET /api/kill-chain/findings` |
| app.js:15827 | `/api/kill-chain/intelligence` | `GET /api/kill-chain/intelligence` |
| app.js:15894 | `/api/kill-chain/intelligence/lookup` | `POST /api/kill-chain/intelligence/lookup` |
| app.js:15930 | `/api/kill-chain/controls` | `GET /api/kill-chain/controls` |
| app.js:16022 | `/api/kill-chain/timeline` | `GET /api/kill-chain/timeline` |
| app.js:16067 | `/api/kill-chain/evidence?limit=150` | `GET /api/kill-chain/evidence` |
| app.js:16124 | `/api/kill-chain/evidence` | `GET /api/kill-chain/evidence` |
| app.js:16185 | `/api/kill-chain/ai/analyze?finding_id=${encodeURIComponent(findingId)}` | `POST /api/kill-chain/ai/analyze` |
| app.js:16259 | `/api/kill-chain/incidents?status=${filter}` | `GET /api/kill-chain/incidents` |
| app.js:16352 | `/api/kill-chain/incidents` | `GET /api/kill-chain/incidents` |
| app.js:16377 | `/api/kill-chain/incidents/${incId}` | `GET /api/kill-chain/incidents/{incident_id}` |
| app.js:16393 | `/api/kill-chain/reports` | `GET /api/kill-chain/reports` |
| app.js:16457 | `/api/kill-chain/reports/generate` | `POST /api/kill-chain/reports/generate` |
| app.js:16496 | `/api/kill-chain/analyze` | `POST /api/kill-chain/analyze` |
| app.js:16525 | `/api/kill-chain/seed-demo?target=${encodeURIComponent(target)}` | `POST /api/kill-chain/seed-demo` |
| app.js:16612 | `/api/integrations/summary` | `GET /api/integrations/summary`, `GET /api/integrations/{integration_id}` |
| app.js:16613 | `/api/integrations/providers` | `GET /api/integrations/providers`, `GET /api/integrations/{integration_id}` |
| app.js:16614 | `/api/integrations` | `GET /api/integrations` |
| app.js:16615 | `/api/ai/llm-status` | `GET /api/ai/llm-status` |
| app.js:16884 | `/api/integrations/providers` | `GET /api/integrations/providers`, `GET /api/integrations/{integration_id}` |
| app.js:17079 | `/api/integrations/test` | `GET /api/integrations/{integration_id}` |
| app.js:17180 | `/api/integrations` | `GET /api/integrations` |
| app.js:17265 | `/api/integrations/${encodeURIComponent(integId)}/rotate` | `POST /api/integrations/{integration_id}/rotate` |
| app.js:17311 | `/api/integrations/${encodeURIComponent(integrationId)}/test` | `POST /api/integrations/{integration_id}/test` |
| app.js:17337 | `/api/integrations/${encodeURIComponent(integrationId)}/toggle?enabled=${shouldEnable}` | `POST /api/integrations/{integration_id}/toggle` |
| app.js:17357 | `/api/integrations/${encodeURIComponent(integrationId)}` | `GET /api/integrations/providers`, `GET /api/integrations/summary`, `GET /api/integrations/health-center`, `GET /api/integrations/{integration_id}` |
| app.js:17378 | `/api/integrations/test-all` | `GET /api/integrations/{integration_id}` |
| app.js:17463 | `/api/tools/health/summary` | `GET /api/tools/health/summary`, `GET /api/tools/health/{tool_id}` |
| app.js:17539 | `/api/tools/health` | `GET /api/tools/health` |
| app.js:17737 | `/api/tools/health/check-all` | `GET /api/tools/health/{tool_id}` |

## Routes without a frontend caller

- `DELETE /api/ai-agents/{agent_id}`
- `DELETE /api/ai/models/{model_id}`
- `DELETE /api/ai/rag/documents/{doc_id}`
- `DELETE /api/automation/workflows/{wf_id}`
- `DELETE /api/datasets/{dataset_id}`
- `DELETE /api/integrations/{integration_id}`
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
- `GET /api/api-monitoring/failures`
- `GET /api/api-monitoring/failures/{failure_id}`
- `GET /api/assets/export`
- `GET /api/auth/status`
- `GET /api/auto-fix/proposals`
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
- `GET /api/findings/{finding_id}/history`
- `GET /api/forensics/autopsy/modules`
- `GET /api/forensics/photorec/browse`
- `GET /api/governance/compliance-matrix`
- `GET /api/health`
- `GET /api/health/dependencies`
- `GET /api/health/live`
- `GET /api/health/ready`
- `GET /api/healthz`
- `GET /api/incidents`
- `GET /api/incidents/{incident_id}`
- `GET /api/infrastructure/inventory`
- `GET /api/infrastructure/security`
- `GET /api/kill-chain/findings/{finding_id}`
- `GET /api/kill-chain/health`
- `GET /api/kill-chain/reports/{report_id}/download`
- `GET /api/kill-chain/stages`
- `GET /api/metrics`
- `GET /api/mysql/metrics`
- `GET /api/network/asn`
- `GET /api/network/bgp`
- `GET /api/network/capture/packets`
- `GET /api/network/geolocation`
- `GET /api/network/isp`
- `GET /api/network/overview`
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
- `GET /api/v1/flags/summary`
- `GET /api/v1/incidents`
- `GET /api/v1/integrations`
- `GET /api/v1/integrations/providers`
- `GET /api/v1/integrations/summary`
- `GET /api/v1/integrations/{integration_id}`
- `GET /api/v1/investigations`
- `GET /api/v1/organizations`
- `GET /api/v1/pcap/health`
- `GET /api/v1/pcap/jobs/{job_id}/findings`
- `GET /api/v1/pcap/jobs/{job_id}/flows`
- `GET /api/v1/pcap/jobs/{job_id}/packets`
- ... and 162 more (API/CLI/agent consumers)
