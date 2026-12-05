---
"ssh-mcp": minor
---

Bound background stdout/stderr retention, including incomplete lines, and report omitted output. Extend read-session-output with optional stream, pageSize and cursor to retrieve stable redacted snapshots across MCP reconnects. Oversized lines are discarded whole; use remote log files for complete history. Recent-line reads are still supported.
