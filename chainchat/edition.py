"""Edition detection: admin = admin edition (may initialise the administrator), client = public edition (may only join a network)."""
from __future__ import annotations

import os

EDITION_ADMIN = "admin"
EDITION_CLIENT = "client"


def _detect() -> str:
    env = str(os.environ.get("CHAINCHAT_EDITION", "")).strip().lower()
    if env in (EDITION_ADMIN, EDITION_CLIENT):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "edition.txt"),
                 os.path.join(os.path.dirname(here), "edition.txt")):
        try:
            with open(path, "r", encoding="utf-8") as f:
                value = str(f.read()).strip().lower()
            if value in (EDITION_ADMIN, EDITION_CLIENT):
                return value
        except Exception:
            continue
    return EDITION_ADMIN


EDITION = _detect()
IS_ADMIN_EDITION = EDITION == EDITION_ADMIN
IS_USER_EDITION = not IS_ADMIN_EDITION
# The public edition must never initialise an administrator or import an administrator certificate.
ALLOW_ADMIN_INIT = IS_ADMIN_EDITION
EDITION_LABEL = "Administrator" if IS_ADMIN_EDITION else "Client"
