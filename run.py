#!/usr/bin/env python3
import logging
import sys
import os
import argparse

# Prevent Python from creating __pycache__ directories in plugin dirs.
# The root service loads plugins via importlib, and root-owned __pycache__
# files block the web service (non-root) from updating/uninstalling plugins.
sys.dont_write_bytecode = True

# Add project directory to Python path (needed before importing src modules)
project_dir = os.path.dirname(os.path.abspath(__file__))
if project_dir not in sys.path:
    sys.path.insert(0, project_dir)

# Cap glibc's malloc arenas before any thread exists (arenas already made
# stay): the in-process twin of the unit's MALLOC_ARENA_MAX=2, for units
# installed before that line. A no-op off glibc. See src/malloc_tuning.py.
from src import malloc_tuning
malloc_tuning.cap_arenas()

# Under systemd the watchdog clock is already running, and start-up (plugin
# loads, initial updates) takes far longer than the render loop's limit. Widen
# it before anything slow is imported; the render loop narrows it again once
# its first frame is on the panel. A no-op outside systemd. Standard library
# only -- see src/display_watchdog.py.
from src import display_watchdog
display_watchdog.watchdog.begin_startup()

# Parse command-line arguments BEFORE any imports
parser = argparse.ArgumentParser(description='LEDMatrix Display Controller')
parser.add_argument('-e', '--emulator', action='store_true',
                    help='Run in emulator mode (uses pygame/RGBMatrixEmulator instead of hardware)')
parser.add_argument('-d', '--debug', action='store_true',
                    help='Enable debug logging and verbose output')
args = parser.parse_args()

# Set emulator mode if requested (must be done BEFORE any imports that check EMULATOR env var)
if args.emulator:
    os.environ["EMULATOR"] = "true"
    print("=" * 60)
    print("LEDMatrix Emulator Mode Enabled")
    print("=" * 60)
    print("Using pygame/RGBMatrixEmulator for display")
    print("Press ESC to exit\n")

# Debug output (only in debug mode or emulator mode)
debug_mode = args.debug or args.emulator or os.environ.get('LEDMATRIX_DEBUG', '').lower() == 'true'
if debug_mode:
    print(f"DEBUG: Project directory: {project_dir}", flush=True)
    print(f"DEBUG: Python path[0]: {sys.path[0]}", flush=True)
    print(f"DEBUG: Current working directory: {os.getcwd()}", flush=True)
    print(f"DEBUG: EMULATOR mode: {os.environ.get('EMULATOR', 'false')}", flush=True)

# Configure logging before importing any other modules
# Use centralized logging configuration
from src.logging_config import setup_logging

log_level = logging.DEBUG if debug_mode else logging.INFO
format_type = 'readable'  # Use 'json' for structured logging in production
# No systemd/journald on Windows to capture stdout persistently -- write a
# file instead, so "what is erroring on this device" is answerable the same
# way the web UI's Logs page answers it on Linux (see get_logs() in
# web_interface/blueprints/api_v3/misc.py, which reads this same path).
_win_log_file = None
if os.name == 'nt':
    from src.instance_paths import data_dir  # LEDMATRIX_DATA_DIR: per-instance logs when one checkout serves several devices
    _log_dir = os.path.join(str(data_dir(project_dir)), 'logs')
    os.makedirs(_log_dir, exist_ok=True)
    _win_log_file = os.path.join(_log_dir, 'display.log')
setup_logging(level=log_level, format_type=format_type, include_location=debug_mode,
             log_file=_win_log_file)

# Before any plugin loads: makes plugins' hardcoded Linux font paths/names
# (e.g. DejaVuSansMono-Bold.ttf) fall back to this project's own bundled
# copies when the real thing isn't present (always true on Windows) --
# see src/common/font_compat.py. A no-op wherever the real font exists.
from src.common import font_compat
font_compat.install()

# Now import the display controller
from src.display_controller import main

if __name__ == "__main__":
    main() 