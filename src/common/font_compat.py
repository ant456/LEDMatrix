"""Makes plugins' hardcoded Linux font assumptions work on Windows too,
without patching each plugin individually.

Plugins routinely call ``PIL.ImageFont.truetype("DejaVuSansMono-Bold.ttf",
size)`` or an absolute Linux path like
``/usr/share/fonts/truetype/dejavu/...`` -- common on the Raspberry Pi this
project is normally built for, where that font ships with the OS. Windows
has neither the absolute path nor (usually) that bare name registered, so
the call raises ``OSError`` and the plugin falls back to PIL's crude
built-in bitmap font -- it "works" but looks broken (see chromaclock-wide's
original get_font(), fixed in its own manager.py; this module is the
general fix for every *other* plugin that does the same thing).

install() wraps ``PIL.ImageFont.truetype`` so that when the real lookup
fails, it retries once against this project's own bundled copies in
assets/fonts/linux-compat/, matched by filename only (a plugin's exact
directory doesn't matter -- only Linux font *names* are this predictable
across plugins). A plugin that already finds a real font (Arial on
Windows, the actual DejaVu on Linux) never touches this fallback.
"""
import logging
import os
from pathlib import Path
from typing import Optional

from PIL import ImageFont

logger = logging.getLogger(__name__)

_COMPAT_DIR = Path(__file__).resolve().parent.parent.parent / "assets" / "fonts" / "linux-compat"
_installed = False
_original_truetype = None


def _bundled_path(font) -> Optional[Path]:
    """If `font` names a file we have a bundled copy of (by filename,
    regardless of what directory -- real or imaginary -- it was asked for
    in), return that copy's path."""
    if not isinstance(font, (str, os.PathLike)):
        return None
    name = os.path.basename(os.fspath(font))
    candidate = _COMPAT_DIR / name
    return candidate if candidate.is_file() else None


def install() -> None:
    """Idempotent; safe to call from multiple entry points (run.py,
    web_interface/app.py) and in tests."""
    global _installed, _original_truetype
    if _installed:
        return
    _original_truetype = ImageFont.truetype

    def patched_truetype(font, size=10, *args, **kwargs):
        try:
            return _original_truetype(font, size, *args, **kwargs)
        except OSError:
            fallback = _bundled_path(font)
            if fallback is None:
                raise
            logger.debug("font_compat: %r not found, using bundled %s instead", font, fallback)
            return _original_truetype(str(fallback), size, *args, **kwargs)

    ImageFont.truetype = patched_truetype
    _installed = True
