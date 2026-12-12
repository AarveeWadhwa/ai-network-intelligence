import subprocess

command = [
    "nettop",
    "-P",
    "-L", "5",
    "-s", "1",
    "-J", "bytes_in,bytes_out"
]

result = subprocess.run(
    command,
    capture_output=True,
    text=True,
    timeout=15
)

print("RETURN CODE:", result.returncode)
print("\nSTDOUT:")
print(repr(result.stdout[:3000]))

print("\nSTDERR:")
print(repr(result.stderr[:1000]))