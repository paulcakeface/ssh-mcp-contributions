---
"ssh-mcp": patch
---

Preserve UTF-8 characters split across SSH chunks in command output and named sessions. Flush incomplete sequences at stream end and retain correct decoded-output truncation counts.
