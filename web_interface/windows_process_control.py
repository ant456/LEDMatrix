"""Windows stand-in for the "ledmatrix"/"ledmatrix-web" systemd services.

There's no systemd on Windows, so the Overview tab's Start/Stop/Restart
Display and Restart Web Service actions need a different way to control
the two processes (run.py, web_interface/app.py) that would otherwise be
systemd units. This tracks each by a PID file under data/pids/ and uses
psutil (already a dependency for the CPU/memory tiles) to start/stop them.

Restarting the web service is the one tricky case: the Flask route
handling the request runs *inside* the process being restarted. It spawns
a small detached relauncher (a separate Python process) that waits a
moment, stops the old process, and starts a new one -- the HTTP response
for the request that triggered it is sent before that happens.
"""
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
# Per-instance when LEDMATRIX_DATA_DIR is set (one shared checkout serving several devices, see
# src/instance_paths.py); otherwise <project>/data as always.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from src.instance_paths import data_dir  # noqa: E402

DATA_DIR = data_dir(PROJECT_ROOT)
PID_DIR = DATA_DIR / 'pids'
LOG_DIR = DATA_DIR / 'logs'
DISPLAY_PID_FILE = PID_DIR / 'display.pid'
WEB_PID_FILE = PID_DIR / 'web.pid'


def _read_pid(pid_file: Path) -> Optional[int]:
    try:
        return int(pid_file.read_text().strip())
    except (FileNotFoundError, ValueError):
        return None


def _is_running(pid: Optional[int]) -> bool:
    if pid is None:
        return False
    import psutil
    try:
        return psutil.Process(pid).is_running()
    except psutil.NoSuchProcess:
        return False


def _terminate(pid: int, timeout: float = 5.0) -> None:
    import psutil
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        proc.wait(timeout=timeout)
    except psutil.NoSuchProcess:
        pass
    except psutil.TimeoutExpired:
        proc.kill()


def _pythonw() -> str:
    """The windowless interpreter next to sys.executable, so a background
    display/web process never pops up a console window. Falls back to
    sys.executable itself if this interpreter doesn't ship one."""
    candidate = str(Path(sys.executable).with_name('pythonw.exe'))
    return candidate if os.path.exists(candidate) else sys.executable


def _spawn(args, pid_file: Path, log_file: Path) -> int:
    PID_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_fh = open(log_file, 'a', encoding='utf-8')
    # DETACHED_PROCESS: no console inherited from this process. CREATE_NO_WINDOW:
    # belt-and-suspenders against a new console window appearing anyway.
    # Combined with launching pythonw.exe (below) instead of python.exe,
    # nothing should ever flash a window on screen.
    creationflags = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
                     | subprocess.CREATE_NO_WINDOW)
    proc = subprocess.Popen(
        args, cwd=str(PROJECT_ROOT), stdout=log_fh, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, creationflags=creationflags, close_fds=True,
    )
    pid_file.write_text(str(proc.pid))
    return proc.pid


# -- display (run.py) ---------------------------------------------------------

def display_status() -> dict:
    pid = _read_pid(DISPLAY_PID_FILE)
    return {'active': _is_running(pid), 'pid': pid}


def start_display() -> dict:
    if display_status()['active']:
        return {'active': True, 'started': False, 'message': 'Already running'}
    pid = _spawn([_pythonw(), 'run.py', '-e'], DISPLAY_PID_FILE, LOG_DIR / 'display.log')
    return {'active': True, 'started': True, 'pid': pid, 'message': 'Display started'}


def stop_display() -> dict:
    pid = _read_pid(DISPLAY_PID_FILE)
    if pid is None or not _is_running(pid):
        return {'active': False, 'stopped': False, 'message': 'Not running'}
    _terminate(pid)
    DISPLAY_PID_FILE.unlink(missing_ok=True)
    return {'active': False, 'stopped': True, 'message': 'Display stopped'}


def restart_display() -> dict:
    stop_display()
    time.sleep(0.5)
    return start_display()


# -- web (web_interface/app.py) -- see module docstring for the self-restart note

def start_web() -> dict:
    if _is_running(_read_pid(WEB_PID_FILE)):
        return {'active': True, 'started': False, 'message': 'Already running'}
    pid = _spawn([_pythonw(), 'web_interface/app.py'], WEB_PID_FILE, LOG_DIR / 'web.log')
    return {'active': True, 'started': True, 'pid': pid, 'message': 'Web service started'}


def restart_web_detached() -> None:
    """Schedule a stop-then-start of the web service a moment from now, in a
    process that isn't this one, so the caller (this process) can still
    answer the HTTP request that asked for this."""
    PID_DIR.mkdir(parents=True, exist_ok=True)
    my_pid = os.getpid()
    script = (
        "import time, sys\n"
        "sys.path.insert(0, r'%s')\n"
        "from web_interface import windows_process_control as c\n"
        "time.sleep(1.0)\n"
        "c._terminate(%d)\n"
        "c.WEB_PID_FILE.unlink(missing_ok=True)\n"
        "c._spawn([c._pythonw(), 'web_interface/app.py'], c.WEB_PID_FILE, c.LOG_DIR / 'web.log')\n"
    ) % (str(PROJECT_ROOT).replace('\\', '\\\\'), my_pid)
    creationflags = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
                     | subprocess.CREATE_NO_WINDOW)
    subprocess.Popen(
        [_pythonw(), '-c', script], cwd=str(PROJECT_ROOT),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=creationflags, close_fds=True,
    )
