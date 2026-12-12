import time
from app.services.process_monitor import ProcessNetworkMonitor

monitor = ProcessNetworkMonitor()

try:
    monitor.start()

    print("Monitoring per-process network usage...\n")

    for i in range(15):
        time.sleep(1)

        metrics = monitor.get_latest_metrics()

        print(f"\n--- Sample {i + 1} ---")

        for process in metrics:
            print(
                f"Application: {process['application']} | "
                f"Process: {process['process_name']} "
                f"(PID: {process['pid']}) | "
                f"Download: {process['download_bytes_per_second']} B/s | "
                f"Upload: {process['upload_bytes_per_second']} B/s | "
                f"Confidence: {process['classification_confidence']}"
            )

finally:
    monitor.stop()