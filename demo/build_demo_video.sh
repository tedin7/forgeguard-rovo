#!/usr/bin/env bash
set -euo pipefail
DEMO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd -- "$DEMO_DIR/.." && pwd)"
OUT="$DEMO_DIR/output"
FFMPEG="${FFMPEG:-/usr/bin/ffmpeg}"
mkdir -p "$OUT"
cd "$APP_DIR"
node "$DEMO_DIR/render_trust_cards.mjs"
if [[ "${1:-}" != "--reuse-recording" ]]; then
  rm -f "$OUT"/page@*.webm "$OUT/screencast.webm"
  node "$DEMO_DIR/record_screencast.mjs"
fi
"$FFMPEG" -hide_banner -loglevel error -y \
  -loop 1 -framerate 60 -t 6 -i "$OUT/hook.png" \
  -i "$OUT/screencast.webm" \
  -loop 1 -framerate 60 -t 10 -i "$OUT/trust.png" \
  -f lavfi -t 55 -i anullsrc=channel_layout=stereo:sample_rate=48000 \
  -filter_complex "[0:v]fps=60,scale=1920:1080,format=yuv420p,setsar=1[v0];[1:v]trim=duration=39,setpts=PTS-STARTPTS,fps=60,scale=1920:1080,format=yuv420p,setsar=1[v1];[2:v]fps=60,scale=1920:1080,format=yuv420p,setsar=1[v2];[v0][v1][v2]concat=n=3:v=1:a=0[video]" \
  -map "[video]" -map 3:a:0 -c:v libx264 -preset medium -crf 18 -r 60 \
  -c:a aac -b:a 128k -pix_fmt yuv420p -movflags +faststart -t 55 \
  "$OUT/forgeguard-demo.mp4"
for SECOND in 3 12 22 32 42 50; do
  "$FFMPEG" -hide_banner -loglevel error -y -ss "$SECOND" -i "$OUT/forgeguard-demo.mp4" \
    -frames:v 1 "$OUT/frame_${SECOND}.png"
done
bash "$DEMO_DIR/verify_demo_video.sh"
