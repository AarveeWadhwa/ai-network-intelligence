"""Example: launches a flood of child processes (a mild 'fork bomb' pattern). Only run it in the sandbox."""
import subprocess
import sys
import time

children = []
for _ in range(60):
    children.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(8)"]))
    time.sleep(0.02)
time.sleep(3)
