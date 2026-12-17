"""Record a raw log and render an excerpt of the same output for a headless CI job."""
import datetime
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

out = Path("proof")
out.mkdir(exist_ok=True)
name = sys.argv[1]
command = ["python", *sys.argv[2:]]
run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
body = "$ " + " ".join(command) + "\n" + run.stdout + f"\nexit={run.returncode}\n"
raw = body.encode()
(out / (name + ".log")).write_bytes(raw)
lines = body.splitlines()
if len(lines) > 25:
    lines = lines[:5] + ["... raw output excerpt ..."] + lines[-19:]
img = Image.new("RGB", (1360, 180 + 22*len(lines)), "#0a0917")
draw = ImageDraw.Draw(img)
path = "C:/Windows/Fonts/consola.ttf" if os.name == "nt" else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
font = ImageFont.truetype(path, 16) if Path(path).exists() else ImageFont.load_default()
draw.text((24, 18), "SUB NANO ULTRA | HEADLESS COMMAND OUTPUT | " + name, font=font, fill="#e4d8ff")
time = datetime.datetime.now(datetime.timezone.utc).isoformat()
draw.text((24, 48), f"{time}   exit {run.returncode}", font=font, fill="#ee907a" if run.returncode else "#86efa1")
for i, line in enumerate(lines):
    draw.text((24, 91 + i*22), line[:130], font=font, fill="#d6d1df")
draw.text((24, img.height-50), "Log SHA256: " + hashlib.sha256(raw).hexdigest(), font=font, fill="#c393ff")
img.save(out / (name + ".png"))
print(body)
sys.exit(run.returncode)
