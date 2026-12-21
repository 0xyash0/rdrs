import os
import pathlib

sandbox = pathlib.Path("data/sandbox")
sandbox.mkdir(parents=True, exist_ok=True)

# 1) Create 50 normal files
for i in range(50):
    (sandbox / f"file_{i}.txt").write_text("normal document content")

# 2) Simulate an attack: overwrite with random bytes + rename
for f in list(sandbox.glob("*.txt")):
    f.write_bytes(os.urandom(20000))
    f.rename(f.with_suffix(".locked"))

print("Safe sandbox simulation complete.")
