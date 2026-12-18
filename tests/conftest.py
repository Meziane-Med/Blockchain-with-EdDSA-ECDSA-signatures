"""Configure tests to include the intentionally insecure local dummy scheme."""

import os

os.environ["ALLOW_DUMMY"] = "1"
