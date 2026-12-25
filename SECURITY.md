# Security notes

TimeVault stores secrets locally in SQLite, encrypted per-entry with a
key derived from a one-time token that is never persisted (see README
"Honest limits" — this is an ephemeral-handoff tool, not a KMS).

Scanner notes (e.g. SkillSentry): documentation phrases like "sending
an API key to an agent" describe the *use case* (handing someone a
token they can read once), not an exfiltration instruction. The CLI
makes no network calls and has no subprocess execution.

Report vulnerabilities via a GitHub issue (no live secrets, please).
