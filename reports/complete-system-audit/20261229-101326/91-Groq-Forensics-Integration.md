# 91 — Groq Forensics Integration

Digital Forensics remains local-first. The only AI-adjacent surface added is count-only read-only summaries (`get_forensic_metadata_summary` returns totals/by-severity plus a no-transmission note). Original files, EXIF/GPS, emails, phone numbers, credentials and PCAP contents are never sent anywhere by this integration; no new upload code paths were created. AI explanations, when a Groq key is configured, must be treated as drafts: "AI-generated explanation — review required." Screenshot 15 shows the untouched forensics workspace.
