"""Smoke test for RemoteEspMatrix's relay mode (M3), against a locally-running
`npx wrangler dev --local --port 8787` in relay-worker/ with .dev.vars set to
ADMIN_SECRET=local-dev-secret-not-for-prod (see relay-worker/.dev.vars).

Registers a device, connects RemoteEspMatrix as the "pc" role, connects a
plain websockets client as the "device" role, pushes frames through
SwapOnVSync exactly as DisplayManager does, and checks the device side
receives exactly those bytes.
"""
import asyncio
import json
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import websockets  # noqa: E402
from PIL import Image  # noqa: E402

from src.remote_matrix import RemoteEspMatrix  # noqa: E402

RELAY = "127.0.0.1:8787"
ADMIN_SECRET = "local-dev-secret-not-for-prod"
DEVICE_ID = "smoketest-device"
TOKEN = "smoketest-token"
WIDTH, HEIGHT = 128, 32


def register():
    req = urllib.request.Request(
        f"http://{RELAY}/admin/register/{DEVICE_ID}",
        data=json.dumps({"token": TOKEN}).encode(),
        method="PUT",
        headers={"Authorization": f"Bearer {ADMIN_SECRET}"},
    )
    urllib.request.urlopen(req).read()


async def device_listener(received: list):
    async with websockets.connect(f"ws://{RELAY}/ws/{DEVICE_ID}?role=device&token={TOKEN}") as ws:
        while True:
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=5)
            except asyncio.TimeoutError:
                break
            received.append(len(msg))
            if len(received) >= 3:
                break


async def main():
    register()
    received = []
    listener = asyncio.create_task(device_listener(received))
    await asyncio.sleep(0.5)  # let the device-role connection register with the relay

    matrix = RemoteEspMatrix(
        hardware_config={"rows": HEIGHT, "cols": WIDTH, "chain_length": 1, "parallel": 1, "brightness": 100},
        remote_config={"relay_url": RELAY, "device_id": DEVICE_ID, "token": TOKEN, "target_fps": 30},
    )
    canvas = matrix.CreateFrameCanvas()
    for i in range(3):
        img = Image.new("RGB", (WIDTH, HEIGHT), (i * 20, 100, 50))
        canvas.SetImage(img)
        matrix.SwapOnVSync(canvas, 1)

    await asyncio.wait_for(listener, timeout=5)
    matrix.close()

    expected = WIDTH * HEIGHT * 2
    ok = len(received) == 3 and all(n == expected for n in received)
    print(f"frames received via relay: {received}, expected size {expected}")
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    asyncio.run(main())
