import os
import pty
import subprocess
import select
import time

master, slave = pty.openpty()

process = subprocess.Popen(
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

os.close(slave)

try:
    print("Testing live nettop output...\n")

    for i in range(5):

        ready, _, _ = select.select([master], [], [], 3)

        if ready:
            data = os.read(master, 8192)
            print(f"Sample read {i + 1}:")
            print(data.decode("utf-8", errors="replace")[:1000])
        else:
            print("No output received within 3 seconds.")

finally:
    process.terminate()
    process.wait(timeout=3)
    os.close(master)