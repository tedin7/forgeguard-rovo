#!/usr/bin/env bash
set -euo pipefail
DEMO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
OUT="$DEMO_DIR/output"
VIDEO="$OUT/forgeguard-demo.mp4"
FFPROBE="${FFPROBE:-/usr/bin/ffprobe}"
test -s "$VIDEO"
"$FFPROBE" -v error -show_streams -show_format -of json "$VIDEO" > "$OUT/ffprobe.json"
python3 - "$OUT" <<'PY'
import json
from pathlib import Path
import sys

out = Path(sys.argv[1])
probe = json.loads((out / "ffprobe.json").read_text())
video = next(stream for stream in probe["streams"] if stream["codec_type"] == "video")
audio = next(stream for stream in probe["streams"] if stream["codec_type"] == "audio")
duration = float(probe["format"]["duration"])
assert video["width"] == 1920, video
assert video["height"] == 1080, video
assert video["r_frame_rate"] == "60/1", video["r_frame_rate"]
assert video["codec_name"] == "h264", video["codec_name"]
assert video["pix_fmt"] == "yuv420p", video["pix_fmt"]
assert audio["codec_name"] == "aac", audio["codec_name"]
assert 45.0 <= duration <= 60.0, duration
for second in (3, 12, 22, 32, 42, 50):
    frame = out / f"frame_{second}.png"
    assert frame.stat().st_size > 10_000, frame
print(f"DEMO_QA_PASS duration={duration:.3f}s video=1920x1080@60 h264/yuv420p audio=aac keyframes=6")
PY
