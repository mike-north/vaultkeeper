---
"@vaultkeeper/wasm": patch
---

The native keeper daemon can issue, list, and revoke process-bound credentials over its version 1 socket. Discovery remains public, and credentials expire with the daemon instance. Revocation ends all grants delegated from the selected credential. Each issuer has its own allotment of direct grants. The socket verifies kernel process generations where available, caps concurrent connections per user, and exposes audit queue drops through status. The socket directory has mode 0711 while the daemon runs and returns to its earlier mode when the daemon stops.
