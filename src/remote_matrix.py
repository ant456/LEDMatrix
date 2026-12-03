"""Duck-typed ``RGBMatrix`` stand-in that streams frames to a remote ESP32.

LEDMatrix Remote (M1): instead of driving real hardware or the
``RGBMatrixEmulator`` pygame window, this backend ships every rendered frame
over a WebSocket connection to an ESP32 HUB75 receiver on the local network.
Selected via ``display.hardware.backend = "remote_esp32"`` in config.json;
see ``DisplayManager._setup_matrix`` in src/display_manager.py for the seam
this plugs into.

Wire format: one binary WebSocket message per frame, raw RGB888 pixels (3
bytes/pixel, row-major, no header), exactly ``width*height*3`` bytes. The
ESP32 side feeds these straight to the HUB75 library's own
``drawPixelRGB888()`` (``Display::showRGB888()`` in display.h), which keeps
its full per-channel PWM precision instead of first rounding down to 16
bits the way an on-panel RGB565 framebuffer would -- this is what avoids
visible banding on smooth gradients (e.g. sky-weather's sky backdrop).
Brightness is baked into the pixel values here, since the firmware does
not (yet) honor a separate brightness channel.

(Earlier revision of this module sent RGB565 and dithered on the PC side
to hide the resulting banding -- spatial dithering on a 128x32 panel this
high-contrast was visibly worse than just sending full precision and
letting the panel's own temporal PWM handle it, the way real rgbmatrix
hardware always did. RGB888 is 1.5x the bytes (12288 vs 8192 for 128x32)
but still trivial bandwidth at typical frame rates, LAN or relay.)

Two connection modes, chosen by what's in ``display.remote_esp32``:
* LAN (M1): ``host``/``port``/``path`` -> plain ``ws://host:port/path``,
  straight to the ESP32's own WebSocket server. No auth beyond being on the
  same network.
* Relay (M3): ``relay_url``/``device_id``/``token`` -> ``wss://<relay_url>/
  ws/<device_id>?role=pc&token=<token>``, through the Cloudflare Worker in
  relay-worker/. Lets the PC reach a device at another house with neither
  side needing a public IP or port forwarding; the device side makes the
  matching ``role=device`` connection. See relay-worker/src/index.js.

Implements only what DisplayManager actually calls on ``self.matrix``:
``width``, ``height``, ``brightness`` (get/set), ``CreateFrameCanvas()``,
``SwapOnVSync(canvas, hold)``, ``Clear()``.
"""

import logging
import queue
import threading
import time
from typing import Any, Optional

from PIL import Image

logger = logging.getLogger(__name__)

#: SwapOnVSync paces itself to this target when the caller's `hold` is 1.
DEFAULT_TARGET_FPS = 30

#: How long a stale connection attempt waits before retrying.
_RECONNECT_DELAY_S = 2.0


import numpy as np  # already a hard dependency (requirements.txt)


def _rgb888_bytes(image: Image.Image, brightness_pct: int) -> bytes:
    """Pack a PIL RGB image into raw RGB888 bytes, scaled by brightness."""
    if image.mode != "RGB":
        image = image.convert("RGB")
    if brightness_pct < 100:
        # Cheap linear scale; matches how the hardware backend's brightness
        # knob is understood elsewhere (0-100 -> 0-100% of full output).
        scale = max(0, min(100, brightness_pct)) / 100.0
        image = Image.eval(image, lambda v: int(v * scale))

    return np.asarray(image, dtype=np.uint8).tobytes()  # row-major, 3 bytes/pixel, no header


class _RemoteCanvas:
    """What ``CreateFrameCanvas()`` hands back: just holds the last image set."""

    __slots__ = ("image", "_size")

    def __init__(self, size: tuple) -> None:
        self._size = size
        self.image: Optional[Image.Image] = None

    def SetImage(self, image: Image.Image, *_args: Any, **_kwargs: Any) -> None:  # noqa: N802
        self.image = image

    def Clear(self) -> None:  # noqa: N802
        self.image = Image.new("RGB", self._size)


class RemoteEspMatrix:
    """Streams frames to one ESP32 over a persistent WebSocket connection."""

    def __init__(self, hardware_config: dict, remote_config: dict) -> None:
        rows = int(hardware_config.get("rows", 32))
        cols = int(hardware_config.get("cols", 64))
        chain_length = int(hardware_config.get("chain_length", 1))
        parallel = int(hardware_config.get("parallel", 1))
        self.width = cols * chain_length
        self.height = rows * parallel
        self._frame_bytes = self.width * self.height * 3  # RGB888, 3 bytes/pixel

        self._brightness = int(hardware_config.get("brightness", 100))
        self._target_fps = float(remote_config.get("target_fps", DEFAULT_TARGET_FPS))
        self._min_frame_interval = 1.0 / self._target_fps if self._target_fps > 0 else 0.0
        self._last_swap_at = 0.0

        relay_url = remote_config.get("relay_url")
        if relay_url:
            device_id = remote_config.get("device_id")
            token = remote_config.get("token")
            if not device_id or not token:
                raise ValueError(
                    "display.remote_esp32.relay_url is set but device_id/token "
                    "are missing")
            relay_url = relay_url.rstrip("/")
            # Plain ws:// only for a local `wrangler dev` relay during testing
            # (it has no TLS); the real deployment is always wss:// (TLS
            # terminated at Cloudflare's edge).
            scheme = "ws" if relay_url.split(":")[0] in ("localhost", "127.0.0.1") else "wss"
            self._uri = f"{scheme}://{relay_url}/ws/{device_id}?role=pc&token={token}"
            self.target_label = f"relay:{relay_url}/{device_id}"
        else:
            host = remote_config.get("host")
            port = int(remote_config.get("port", 80))
            path = remote_config.get("path", "/frame")
            if not host:
                raise ValueError(
                    "display.hardware.backend is 'remote_esp32' but neither "
                    "display.remote_esp32.host nor .relay_url is set")
            self._uri = f"ws://{host}:{port}{path}"
            self.target_label = f"{host}:{port}"

        self._queue: "queue.Queue[bytes]" = queue.Queue(maxsize=1)
        self._connected = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run_sender_loop, name="RemoteEspMatrix-sender", daemon=True)
        self._thread.start()

    # -- RGBMatrix-compatible surface -----------------------------------

    @property
    def brightness(self) -> int:
        return self._brightness

    @brightness.setter
    def brightness(self, value: int) -> None:
        self._brightness = int(value)

    def CreateFrameCanvas(self) -> _RemoteCanvas:  # noqa: N802
        return _RemoteCanvas((self.width, self.height))

    def SwapOnVSync(self, canvas: _RemoteCanvas, hold: int = 1) -> _RemoteCanvas:  # noqa: N802
        if canvas.image is not None:
            self._enqueue_frame(canvas.image)
        self._pace(hold)
        return canvas

    def Clear(self) -> None:  # noqa: N802
        self._enqueue_frame(Image.new("RGB", (self.width, self.height)))

    @property
    def connected(self) -> bool:
        """Whether the WebSocket link to the ESP32 is currently up."""
        return self._connected.is_set()

    def close(self) -> None:
        self._stop.set()

    # -- internals --------------------------------------------------------

    def _pace(self, hold: int) -> None:
        if self._min_frame_interval <= 0:
            return
        target = self._min_frame_interval * max(1, hold)
        now = time.monotonic()
        remaining = target - (now - self._last_swap_at)
        if remaining > 0:
            time.sleep(remaining)
        self._last_swap_at = time.monotonic()

    def _enqueue_frame(self, image: Image.Image) -> None:
        if image.size != (self.width, self.height):
            image = image.resize((self.width, self.height))
        payload = _rgb888_bytes(image, self._brightness)
        try:
            self._queue.get_nowait()  # drop any stale unsent frame
        except queue.Empty:
            pass
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            pass  # sender is momentarily behind; next frame will replace it

    def _run_sender_loop(self) -> None:
        import asyncio
        asyncio.run(self._sender_main())

    async def _sender_main(self) -> None:
        import websockets

        while not self._stop.is_set():
            try:
                async with websockets.connect(self._uri, open_timeout=5) as ws:
                    logger.info("remote_matrix: connected to %s", self._uri)
                    self._connected.set()
                    await self._pump(ws)
            except Exception as exc:  # noqa: BLE001 - reconnect on anything
                logger.warning("remote_matrix: connection to %s lost (%s); retrying", self._uri, exc)
            finally:
                self._connected.clear()
            if not self._stop.is_set():
                await self._sleep_async(_RECONNECT_DELAY_S)

    async def _pump(self, ws) -> None:
        import asyncio
        loop = asyncio.get_running_loop()
        while not self._stop.is_set():
            try:
                # Bounded wait so close() can unblock this executor thread
                # instead of it sitting on queue.get() forever.
                payload = await loop.run_in_executor(
                    None, self._queue.get, True, 0.5)
            except queue.Empty:
                continue
            if len(payload) != self._frame_bytes:
                continue  # size mismatch (e.g. mid-resize); drop rather than desync the ESP32
            await ws.send(payload)

    @staticmethod
    async def _sleep_async(seconds: float) -> None:
        import asyncio
        await asyncio.sleep(seconds)
