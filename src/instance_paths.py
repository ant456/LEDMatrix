"""Where THIS process keeps its per-instance files, so one checkout can serve several devices.

One shared codebase (and one virtualenv) can run any number of LEDMatrix instances -- one per remote_esp32
device -- as long as each is pointed at its own config and data directories through the environment. Nothing here
changes behaviour when the variables are unset: a normal single-instance install resolves exactly the paths it
always did (``<project>/config/...`` and ``<project>/data/...``).

``LEDMATRIX_CONFIG_PATH``
    Absolute path of this instance's config.json. Everything that lives beside the main config follows it into
    the same directory: config_secrets.json, saved_repositories.json, uninstalled_plugins.json and backups/.
``LEDMATRIX_DATA_DIR``
    This instance's data directory: logs/, pids/ and operation_history.json.

The other per-instance settings need no code of their own and are read where they were always read:
``LEDMATRIX_WEB_PORT`` (web_interface/app.py), ``LEDMATRIX_CACHE_DIR`` (src/cache_manager.py), and TEMP/TMP
(the display<->web control-port file, the preview image and the status files all live under the OS temp dir).

Standard library only, so any module -- including run.py before anything else is imported -- can use it.
"""

import os
from pathlib import Path
from typing import Optional

CONFIG_PATH_ENV = "LEDMATRIX_CONFIG_PATH"
DATA_DIR_ENV = "LEDMATRIX_DATA_DIR"


def config_path_override() -> Optional[str]:
    """The config.json path named by LEDMATRIX_CONFIG_PATH, or None when unset/blank."""
    value = (os.environ.get(CONFIG_PATH_ENV) or "").strip()
    return value or None


def override_config_dir() -> Optional[Path]:
    """The directory holding the overriding config.json (and its sibling files), or None when not overridden."""
    override = config_path_override()
    return Path(override).resolve().parent if override else None


def data_dir(project_root) -> Path:
    """This instance's data directory: LEDMATRIX_DATA_DIR if set, else ``<project_root>/data``."""
    value = (os.environ.get(DATA_DIR_ENV) or "").strip()
    return Path(value) if value else Path(project_root) / "data"
