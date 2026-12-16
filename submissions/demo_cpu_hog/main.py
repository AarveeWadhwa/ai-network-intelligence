"""Demo fixture: intentionally consumes CPU so the sandbox can flag it."""
import math

value = 0.0
while True:
    value += math.sqrt(12345.678) * math.sin(value)
