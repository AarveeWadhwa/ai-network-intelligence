
import subprocess
import re


class NetworkProbe:

    def __init__(self, host="1.1.1.1"):
        self.host = host

    def measure_network_quality(self):

        try:
            result = subprocess.run(
                [
                    "ping",
                    "-c", "5",
                    "-W", "1000",
                    self.host
                ],
                capture_output=True,
                text=True,
                timeout=12
            )

            output = result.stdout + result.stderr

            # Extract packet loss percentage
            loss_match = re.search(
                r"(\d+(?:\.\d+)?)%\s*packet loss",
                output
            )

            packet_loss = (
                float(loss_match.group(1))
                if loss_match else None
            )

            # Extract average round-trip latency
            latency_match = re.search(
                r"(?:round-trip|rtt).*?=\s*"
                r"[\d.]+/([\d.]+)/",
                output,
                re.IGNORECASE
            )

            latency = (
                float(latency_match.group(1))
                if latency_match else None
            )

            return {
                "target": self.host,
                "latency_ms": latency,
                "packet_loss_percent": packet_loss,
                "probes_sent": 5,
                "status": (
                    "success"
                    if result.returncode == 0
                    else "partial_or_failed"
                )
            }

        except subprocess.TimeoutExpired:

            return {
                "target": self.host,
                "latency_ms": None,
                "packet_loss_percent": None,
                "probes_sent": 5,
                "status": "timeout"
            }

        except Exception as error:

            return {
                "target": self.host,
                "latency_ms": None,
                "packet_loss_percent": None,
                "probes_sent": 5,
                "status": "error",
                "message": str(error)
            }
