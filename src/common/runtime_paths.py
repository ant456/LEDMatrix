"""Shared runtime file paths used by both the display process and the web UI.

On the Pi these are fixed under ``/tmp`` on purpose (the display process and
the web UI are separate processes that must agree on the path without a
config round-trip). ``/tmp`` doesn't exist on Windows, so there the same
names resolve under the OS temp directory instead. Both sides must import
from here rather than hardcoding the path.
"""

import os
import tempfile

_POSIX_TMP = "/tmp"


def shared_tmp_path(filename: str) -> str:
    """Return the fixed shared-tmp path for ``filename`` (POSIX) or an
    equivalent path under the OS temp dir (Windows)."""
    if os.name == "nt":
        return os.path.join(tempfile.gettempdir(), filename)
    return f"{_POSIX_TMP}/{filename}"
