
import asyncio
import json
import websockets


async def test_live_stream():

    uri = "ws://127.0.0.1:8000/api/network/live"

    async with websockets.connect(uri) as websocket:

        print("Connected to live network stream!\n")

        for i in range(15):

            message = await websocket.recv()
            metrics = json.loads(message)

            print(f"Measurement {i + 1}")
            print("Download:", metrics["download_speed_mbps"], "Mbps")
            print("Upload:", metrics["upload_speed_mbps"], "Mbps")
            print("Latency:", metrics["latency_ms"], "ms")
            print("Packet loss:", metrics["packet_loss_percent"], "%")
            print("Probe status:", metrics["latency_probe_status"])
            print("-" * 40)


asyncio.run(test_live_stream())
