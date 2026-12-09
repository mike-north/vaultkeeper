---
'vaultkeeper': patch
---

The YubiKey backend no longer lists `delete` among its presence-enforced operations, since deleting a stored secret does not require a touch (#351).
