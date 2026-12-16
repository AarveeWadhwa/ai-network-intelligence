"""Example: a program that burns CPU forever. The pipeline should flag it."""
import math
import time

x = 0.0
while True:
    x += math.sqrt(12345.678) * math.sin(x)
    time.sleep(0.1)