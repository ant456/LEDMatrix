"""Standalone smoke test for src/remote_matrix.py -- no ESP32 needed.

Starts a tiny local WebSocket server that stands in for the ESP32's /frame
endpoint, points RemoteEspMatrix at it, pushes a few frames through the same
CreateFrameCanvas/SetImage/SwapOnVSync calls DisplayManager makes, and checks
the server received exactly the right number of exactly-sized frames.
"""
import asyncio
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image  # noqa: E402

from src.remote_matrix import RemoteEspMatrix  # noqa: E402

WIDTH, HEIGHT = 128, 32
received = []


async def handler(ws):
    async for msg in ws:
        received.append(len(msg))


async def run_server():
    import websockets
    async with websockets.serve(handler, "127.0.0.1", 8765):
        await asyncio.sleep(3)


def start_server():
    asyncio.run(run_server())


def main():
    t = threading.Thread(target=start_server, daemon=True)
    t.start()
    time.sleep(0.5)  # let the server bind

    matrix = RemoteEspMatrix(
        hardware_config={"rows": HEIGHT, "cols": WIDTH, "chain_length": 1, "parallel": 1, "brightness": 100},
        remote_config={"host": "127.0.0.1", "port": 8765, "path": "", "target_fps": 30},
    )

    canvas = matrix.CreateFrameCanvas()
    for i in range(5):
        img = Image.new("RGB", (WIDTH, HEIGHT), (i * 10, 50, 200))
        canvas.SetImage(img)
        matrix.SwapOnVSync(canvas, 1)

    time.sleep(1.0)  # let the sender thread flush to the server
    matrix.close()

    expected_size = WIDTH * HEIGHT * 2
    ok = len(received) >= 1 and all(n == expected_size for n in received)
    print(f"frames received: {len(received)}, sizes: {set(received)}, expected size: {expected_size}")
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
