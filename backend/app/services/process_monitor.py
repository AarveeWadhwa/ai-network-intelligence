
import os
import pty
import re
import select
import subprocess
import threading
import time
import csv
from app.services.application_mapper import classify_process
from datetime import datetime, timezone


class ProcessNetworkMonitor:

    def __init__(self):

        self.process = None
        self.running = False

        self.master_fd = None
        self.reader_thread = None

        self.previous_counters = {}
        self.latest_process_metrics = []

        self.lock = threading.Lock()

    def start(self):

        if self.running:
            return

        master, slave = pty.openpty()

        try:
            self.process = subprocess.Popen(
                [
                    "nettop",
                    "-P",
                    "-L", "0",
                    "-s", "1",
                    "-J", "bytes_in,bytes_out"
                ],
                stdout=slave,
                stderr=subprocess.DEVNULL
            )

        except Exception:
            os.close(master)
            os.close(slave)
            raise

        os.close(slave)

        self.master_fd = master
        self.running = True

        self.reader_thread = threading.Thread(
            target=self._read_output,
            daemon=True
        )

        self.reader_thread.start()

    def _process_row(self, line):

        try:
            row = next(csv.reader([line]))

            if len(row) < 3:
                return

            identifier = row[0].strip()

            # Ignore repeated CSV headers
            if not identifier or row[1].strip() == "bytes_in":
                return

            match = re.search(r"\.(\d+)$", identifier)

            if not match:
                return

            pid = int(match.group(1))
            process_name = identifier[:match.start()]

            bytes_in = int(row[1])
            bytes_out = int(row[2])

        except (ValueError, IndexError, StopIteration):
            return

        now = time.monotonic()

        with self.lock:

            previous = self.previous_counters.get(pid)

            if previous is None:

                download_delta = 0
                upload_delta = 0
                elapsed = 1.0

            else:

                prev_in, prev_out, prev_time = previous

                elapsed = max(now - prev_time, 0.001)

                # Handle counter resets
                if bytes_in >= prev_in:
                    download_delta = bytes_in - prev_in
                else:
                    download_delta = 0

                if bytes_out >= prev_out:
                    upload_delta = bytes_out - prev_out
                else:
                    upload_delta = 0

            self.previous_counters[pid] = (
                bytes_in,
                bytes_out,
                now
            )
            classification = classify_process(pid)

            application = (
                classification["application"]
                if classification
                else "Other / Unattributed"
            )

            confidence = (
                classification["confidence"]
                if classification
                else "low"
            )
            self.latest_process_metrics = [
                item for item in self.latest_process_metrics
                if item["pid"] != pid
            ]

            self.latest_process_metrics.append({
                "pid": pid,
                "process_name": process_name,
                "application": application,
                "classification_confidence": confidence,

                "download_bytes_per_second": round(
                    download_delta / elapsed, 2
                ),

                "upload_bytes_per_second": round(
                    upload_delta / elapsed, 2
                ),

                "total_downloaded_bytes": bytes_in,
                "total_uploaded_bytes": bytes_out,

                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat()
            })

            # Remove processes not seen for more than 10 seconds
            stale_pids = [
                old_pid
                for old_pid, value in self.previous_counters.items()
                if now - value[2] > 10
            ]

            for old_pid in stale_pids:
                del self.previous_counters[old_pid]

            self.latest_process_metrics = [
                item for item in self.latest_process_metrics
                if item["pid"] in self.previous_counters
            ]

    def _read_output(self):

        buffer = ""

        while self.running:

            try:
                ready, _, _ = select.select(
                    [self.master_fd], [], [], 2
                )

                if not ready:
                    continue

                data = os.read(self.master_fd, 65536)

                if not data:
                    break

                buffer += data.decode(
                    "utf-8", errors="replace"
                )

                while "\n" in buffer:

                    line, buffer = buffer.split("\n", 1)

                    self._process_row(line.strip())

            except OSError:
                break

    def get_latest_metrics(self):

        with self.lock:
            return list(self.latest_process_metrics)

    def stop(self):

        self.running = False

        if self.process:

            self.process.terminate()

            try:
                self.process.wait(timeout=3)

            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

        if self.reader_thread:
            self.reader_thread.join(timeout=3)

        if self.master_fd is not None:

            try:
                os.close(self.master_fd)
            except OSError:
                pass

            self.master_fd = None
