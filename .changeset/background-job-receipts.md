---
"ssh-mcp": minor
---

Reserve session names and capacity before SSH dispatch; retain bounded background job receipts with IDs, exit codes and output; prevent automatic replay when an exec acknowledgement is lost. Bound startup waits and stop late channels. Expose retained receipts through the existing MCP tools.

Receipts and output pages are process-local. Inspect remote state before retrying an uncertain job; receipt absence, expiry or server restart is not proof it never executed.
