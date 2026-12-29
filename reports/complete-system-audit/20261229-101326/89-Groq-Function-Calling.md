# 89 — Groq Function Calling

Allowlist (only): get_model_status, get_tool_availability, get_application_health, get_selected_project_summary, get_existing_assessment_summary, get_redacted_findings_summary, get_report_summary, get_forensic_metadata_summary, get_application_documentation.

Controls: strict JSON schemas (additionalProperties=false, string length/enum bounds), workspace equality check, admin/operator role required, 30s tool timeout cap, 8 KB output cap, error payloads returned to the model instead of executing anything else. No shell/PowerShell/SQL/filesystem/credential/scan functions exist. Disabled unless `GROQ_TOOL_CALLING_ENABLED=true` **and** the caller passes tools_enabled. Tests G28-G32/G35-G37.
