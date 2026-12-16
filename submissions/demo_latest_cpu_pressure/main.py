"""Demo fixture: intentionally occupies a CPU core for the sandbox check."""

value = 0
while True:
    value += 1
