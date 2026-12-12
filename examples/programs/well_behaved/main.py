"""Example: a normal, polite program. The pipeline should pass it."""
import time

total = 0
for i in range(8):
    total += sum(range(200_000))
    time.sleep(0.4)
print("done", total)
