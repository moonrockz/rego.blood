"""Cross-check the Blood CLI against Python zoneinfo for the pinned tzdata."""

from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo

from generate_zones import SOURCE_SHA256


def check(binary, source, root):
    if sha256(source.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise ValueError("pass the same tzdata.zi used by generate_zones.py")
    # Use unbounded TZif data, including its own extrapolation rules.
    zones = root / "zones"
    subprocess.run(["zic", "-b", "fat", "-d", zones, source], check=True)
    policy = root / "calendar.rego"
    policy.write_text('''package calendar
        times := [time.format([x.ns, x.zone, "2006-01-02 15:04:05 MST"]) | some x in input]
    ''')
    # Sample all three history segments and both sides of the table cuts.
    seconds = (-9223372036, -2208988800, -1, 0, 1615705200, 1699164000,
               2145916799, 2145916800, 2204600000, 9100000000)
    samples = []
    for path in sorted(zones.rglob("*")):
        if path.is_file():
            name = path.relative_to(zones).as_posix()
            with path.open("rb") as stream:
                tz = ZoneInfo.from_file(stream)
            for stamp in seconds:
                value = datetime.fromtimestamp(stamp, tz).strftime("%Y-%m-%d %H:%M:%S %Z")
                samples.append((dict(zone=name, ns=stamp * 10**9), value))
    if len(samples) != 598 * len(seconds):
        raise AssertionError(f"unexpected sample count {len(samples)}")
    inputs = root / "input.json"
    for i in range(0, len(samples), 30):
        batch = samples[i:i + 30]
        inputs.write_text(json.dumps([x for x, _ in batch]))
        actual = json.loads(subprocess.check_output([binary, policy, "data.calendar.times", inputs], timeout=5))
        if len(actual) != len(batch):
            raise AssertionError(f"missing results for batch at {i}")
        for (case, want), got in zip(batch, actual):
            if got != want:
                raise AssertionError((case, want, got))
    print(f"{len(samples)} timestamps matched zoneinfo")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        check(Path(sys.argv[1]).resolve(),
              Path(sys.argv[2] if len(sys.argv) > 2 else "/usr/share/zoneinfo/tzdata.zi"),
              Path(directory))
