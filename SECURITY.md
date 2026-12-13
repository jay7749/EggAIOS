# Security Policy

Report vulnerabilities privately via GitHub -> Security -> *Report a vulnerability* on https://github.com/jay7749/EggAIOS (do not open public issues). Best-effort response, typically within 7 days. Only the latest release is supported.

## Model and limits (read this)
- The board, locks, fencing tokens, agent credentials (Windows DPAPI-protected) and Git hooks **only protect the managed write interface**. They are **not OS-level isolation**: any process running as the same Windows user can read/modify the files. Do not treat it as a sandbox against hostile code.
- Choose your own `EGG_OPERATOR_OVERRIDE_KEY`; keep it out of the repository, shell history and logs. Rotating/issuing credentials and forced recovery require it.
- No telemetry and no network access in the coordination core. The optional CLI-process helpers invoke only vendor CLIs that *you* installed and logged in to.
- Alpha software: APIs, board schema and CLI flags may change.
