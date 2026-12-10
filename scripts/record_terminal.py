"""Record a demo script's real terminal session and render it as an MP4.

Step 1 runs the command, reads its combined output as it is produced and stores
every line with the time it appeared (asciinema-style .cast-like JSON).
Step 2 replays that timeline at real speed into video frames of a terminal
window (monospace text, scrolling), encoded with ffmpeg. Nothing else on the
computer is captured.
"""
import argparse
import json
import os
import re
import subprocess
import textwrap
import time

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

COLS, ROWS = 150, 44
FONTS = [("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
         ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
          "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
         ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc")]
FONT, FONT_BOLD = next((f for f in FONTS if os.path.exists(f[0])), FONTS[0])
SIZE = 15
BG, FG, DIM = (12, 16, 24), (220, 224, 230), (130, 140, 155)
HEAD, OK, BAD, WEAK = (110, 200, 255), (120, 220, 140), (255, 110, 100), (255, 200, 90)


def record(command: list[str], env: dict, timeline_path: str, title: str) -> list:
    events = [(0.0, f"$ {title}")]
    start = time.time()
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        print(line, flush=True)
        events.append((round(time.time() - start, 3), line))
    proc.wait()
    events.append((round(time.time() - start, 3), ""))
    with open(timeline_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"title": title, "cols": COLS, "exit_code": proc.returncode,
                   "events": events}, f, indent=0)
        f.write("\n")
    return events


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def colour(line: str):
    if line.startswith("» "):
        return (255, 255, 255), True
    if line.startswith("$ "):
        return OK, True
    if line.startswith("==="):
        return HEAD, True
    upper = line.upper()
    if "FAIL" in upper or "INVALID" in upper or "REJECT" in upper or "ERROR" in upper:
        return BAD, False
    if "WEAK" in upper or "CHEAT" in upper or "MALLORY" in upper[:10]:
        return WEAK, False
    if "OK" in line or "accepted" in line or "decrypted" in line:
        return OK, False
    return FG, False


def render(events: list, out: str, title: str, fps: int, tail: float):
    font = ImageFont.truetype(FONT, SIZE)
    bold = ImageFont.truetype(FONT_BOLD, SIZE)
    cw = font.getbbox("M")[2]
    lh = SIZE + 4
    bar = 30
    width = (cw * COLS + 24) // 2 * 2
    height = (lh * ROWS + bar + 16) // 2 * 2
    ffmpeg = subprocess.Popen(
        [imageio_ffmpeg.get_ffmpeg_exe(), "-y", "-loglevel", "error", "-f", "rawvideo",
         "-pix_fmt", "rgb24", "-s", f"{width}x{height}", "-r", str(fps), "-i", "-",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18", "-movflags", "+faststart", out],
        stdin=subprocess.PIPE)
    screen: list[str] = []
    index = 0
    total = events[-1][0] + tail
    frames = int(total * fps) + 1
    for frame in range(frames):
        now = frame / fps
        while index < len(events) and events[index][0] <= now:
            line = events[index][1]
            emphasis = "\x1b[1m" in line
            line = ANSI.sub("", line)
            if emphasis and not line.startswith("==="):
                line = "» " + line.removeprefix(">>> ")
            wrapped = textwrap.wrap(line, COLS, subsequent_indent="    ", drop_whitespace=False) or [""]
            screen.extend(wrapped)
            index += 1
        image = Image.new("RGB", (width, height), BG)
        draw = ImageDraw.Draw(image)
        draw.rectangle([0, 0, width, bar], fill=(32, 38, 50))
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            draw.ellipse([12 + i * 20, 9, 24 + i * 20, 21], fill=c)
        draw.text((80, 7), f"{title}    t = {now:5.1f} s", font=font, fill=DIM)
        y = bar + 8
        for line in screen[-ROWS:]:
            fill, is_bold = colour(line)
            draw.text((12, y), line, font=bold if is_bold else font, fill=fill)
            y += lh
        if int(now * 2) % 2 == 0:
            cy = bar + 8 + min(len(screen), ROWS) * lh
            if cy + lh <= height:
                draw.rectangle([12, cy + 2, 12 + cw, cy + lh - 2], fill=FG)
        ffmpeg.stdin.write(image.tobytes())
    ffmpeg.stdin.close()
    ffmpeg.wait()
    print(f"{frames} frames, {total:.0f} s, {width}x{height} -> {out}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--title", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--timeline", required=True)
    parser.add_argument("--fps", type=int, default=10)
    parser.add_argument("--tail", type=float, default=4.0)
    parser.add_argument("--render-only", action="store_true", help="re-render an existing timeline")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.render_only:
        with open(args.timeline, encoding="utf-8") as f:
            events = json.load(f)["events"]
    else:
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        events = record(args.command, env, args.timeline, args.title)
    render(events, args.out, args.title, args.fps, args.tail)


if __name__ == "__main__":
    main()
