"""Configure tests to include the intentionally insecure local dummy scheme."""

import os

os.environ.setdefault("ALLOW_DUMMY", "1")
