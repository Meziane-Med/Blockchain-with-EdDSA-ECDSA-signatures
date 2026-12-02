"""Signature module registry with an opt-in insecure development scheme."""

import os

from crypto import ecdsa_scheme, eddsa_scheme

SCHEMES = {"ecdsa": ecdsa_scheme, "eddsa": eddsa_scheme}
if os.environ.get("ALLOW_DUMMY") == "1":
    from chain import dummy_scheme

    SCHEMES["dummy"] = dummy_scheme
