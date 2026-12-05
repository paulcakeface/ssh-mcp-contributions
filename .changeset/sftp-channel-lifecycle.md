---
"ssh-mcp": patch
---

Bound SFTP channel startup and teardown, dispose late acknowledgements, protect transfers against idle connection reaping, and use bounded stream completion for legacy text transfers. Preserve confirmed file results when channel close acknowledgement is missing; never replay a file operation.
