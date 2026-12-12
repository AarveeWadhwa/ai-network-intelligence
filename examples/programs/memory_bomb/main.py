"""Example: a program that keeps allocating memory. The pipeline should flag it."""
import time

hoard = []
while True:
    hoard.append(bytearray(40 * 1024 * 1024))     # 40 MB at a time
    time.sleep(0.1)
