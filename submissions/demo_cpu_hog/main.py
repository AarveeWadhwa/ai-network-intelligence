"""Demo fixture: intentionally consumes CPU so the sandbox can flag it."""
import math
import time

value = 0.0
while True:
    value += math.sqrt(12345.678) * math.sin(value)
    time.sleep(0.01)