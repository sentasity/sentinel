"""What the deployed function ships must start.

The Lambda asset installs `requirements-lambda.txt` afresh on every deploy, and
the handler initialises the Sentry SDK at import. An SDK release that drops an
option the receiver passes therefore stops the whole function, health check
included, and a test that mocks the SDK cannot see it.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Nothing listens on the discard port, so the SDK comes up and sends nowhere.
FAKE_DSN = "https://public@127.0.0.1:9/1"

EXACT_PIN = re.compile(r"^[A-Za-z0-9._-]+(\[[a-z,]+\])?==[0-9][0-9A-Za-z.]*$")


def test_every_shipped_package_is_pinned_exactly():
    lines = (REPO_ROOT / "requirements-lambda.txt").read_text().splitlines()
    requirements = [line for line in lines if line and not line.startswith("#")]

    assert requirements
    assert [r for r in requirements if not EXACT_PIN.match(r)] == []


def test_the_handler_starts_with_the_real_sentry_sdk():
    """A fresh interpreter with a DSN set, as the deployed function has."""
    probe = (
        "import receiver.handler, sentry_sdk, sys; "
        "sys.exit(0 if sentry_sdk.get_client().is_active() else 1)"
    )
    ran = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=REPO_ROOT,
        env={**os.environ, "SENTRY_DSN": FAKE_DSN},
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert ran.returncode == 0, ran.stderr or "the Sentry SDK did not come up"
