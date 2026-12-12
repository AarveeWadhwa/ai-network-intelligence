
import psutil
import time
import asyncio

from datetime import datetime, timezone
from threading import Lock

from app.services.network_probe import NetworkProbe


class NetworkMonitor:

    def __init__(self):

        self.lock = Lock()

        self.previous = psutil.net_io_counters()
        self.previous_interfaces = psutil.net_io_counters(pernic=True)
        self.previous_time = time.monotonic()

        self.latest_metrics = None

        # Network quality monitoring
        self.network_probe = NetworkProbe(host="1.1.1.1")

        self.latest_quality = {
            "probe_target": "1.1.1.1",
            "latency_ms": None,
            "packet_loss_percent": None,
            "probes_sent": 5,
            "latency_probe_status": "pending",
            "probe_timestamp": None
        }

    def collect_metrics(self):

        with self.lock:

            current_time = time.monotonic()
            current = psutil.net_io_counters()
            current_interfaces = psutil.net_io_counters(pernic=True)

            if current is None:
                return self.latest_metrics

            elapsed = max(
                current_time - self.previous_time, 0.001
            )

            download_bytes = max(
                0, current.bytes_recv - self.previous.bytes_recv
            )

            upload_bytes = max(
                0, current.bytes_sent - self.previous.bytes_sent
            )

            download_mbps = (
                download_bytes * 8 / elapsed
            ) / 1_000_000

            upload_mbps = (
                upload_bytes * 8 / elapsed
            ) / 1_000_000

            interface_status = psutil.net_if_stats()
            interfaces = {}

            for name, stats in current_interfaces.items():

                previous_stats = self.previous_interfaces.get(name)

                if previous_stats is None:
                    continue

                interface_download = max(
                    0, stats.bytes_recv - previous_stats.bytes_recv
                )

                interface_upload = max(
                    0, stats.bytes_sent - previous_stats.bytes_sent
                )

                status = interface_status.get(name)

                interfaces[name] = {
                    "is_up": status.isup if status else False,

                    "download_mbps": round(
                        interface_download * 8 / elapsed / 1_000_000,
                        4
                    ),

                    "upload_mbps": round(
                        interface_upload * 8 / elapsed / 1_000_000,
                        4
                    )
                }

            metrics = {
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),

                "sampling_interval_seconds": round(elapsed, 2),

                "download_speed_mbps": round(download_mbps, 4),

                "upload_speed_mbps": round(upload_mbps, 4),

                "total_downloaded_bytes": current.bytes_recv,

                "total_uploaded_bytes": current.bytes_sent,

                "packets_received": current.packets_recv,

                "packets_sent": current.packets_sent,

                "incoming_errors": current.errin,

                "outgoing_errors": current.errout,

                "incoming_drops": current.dropin,

                "outgoing_drops": current.dropout,

                "interfaces": interfaces
            }

            self.previous = current
            self.previous_interfaces = current_interfaces
            self.previous_time = current_time

            self.latest_metrics = metrics

            return metrics

    def get_latest_metrics(self):

        with self.lock:

            if self.latest_metrics is None:
                return None

            return {
                **self.latest_metrics,
                **self.latest_quality
            }

    async def collect_network_quality(self):

        while True:

            result = await asyncio.to_thread(
                self.network_probe.measure_network_quality
            )

            with self.lock:

                self.latest_quality = {
                    "probe_target": result["target"],
                    "latency_ms": result["latency_ms"],
                    "packet_loss_percent": result["packet_loss_percent"],
                    "probes_sent": result["probes_sent"],
                    "latency_probe_status": result["status"],
                    "probe_timestamp": datetime.now(
                        timezone.utc
                    ).isoformat()
                }

            await asyncio.sleep(10)

    async def run(self):

        metrics_task = asyncio.create_task(
            self.collect_metrics_loop()
        )

        quality_task = asyncio.create_task(
            self.collect_network_quality()
        )

        try:
            await asyncio.gather(
                metrics_task,
                quality_task
            )

        finally:

            metrics_task.cancel()
            quality_task.cancel()

            await asyncio.gather(
                metrics_task,
                quality_task,
                return_exceptions=True
            )

    async def collect_metrics_loop(self):

        while True:

            self.collect_metrics()

            await asyncio.sleep(1)
