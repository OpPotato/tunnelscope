#!/usr/bin/env python3
"""Generate the TunnelScope macOS app icon.

Creates assets/app-icon/TunnelScope.icns using a deterministic Pillow drawing of
TunnelScope's approved "Tunnel Lens" direction: a blue VPN tunnel inspected by a
magnifying lens.
"""

from __future__ import annotations

import math
import shutil
import subprocess
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = PROJECT_ROOT / "assets" / "app-icon"
ICNS_PATH = OUTPUT_DIR / "TunnelScope.icns"
PREVIEW_PATH = OUTPUT_DIR / "TunnelScope-1024.png"

ICONSET_NAMES = {
    16: "icon_16x16.png",
    32: "icon_16x16@2x.png",
    32_000: "icon_32x32.png",
    64: "icon_32x32@2x.png",
    128: "icon_128x128.png",
    256: "icon_128x128@2x.png",
    256_000: "icon_256x256.png",
    512: "icon_256x256@2x.png",
    512_000: "icon_512x512.png",
    1024: "icon_512x512@2x.png",
}


def rounded_rect_mask(size: int, radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle((0, 0, size, size), radius=radius, fill=255)
    return mask


def gradient_background(size: int) -> Image.Image:
    c1 = (100, 210, 255)
    c2 = (10, 132, 255)
    c3 = (9, 33, 61)

    axis = np.linspace(0.0, 1.0, size, dtype=np.float32)
    nx, ny = np.meshgrid(axis, axis)
    radial = np.minimum(1.0, np.hypot(nx - 0.22, ny - 0.18) / 1.08)
    mid = np.clip((radial - 0.20) / 0.50, 0.0, 1.0)[..., None]
    dark = np.clip((radial - 0.56) / 0.44, 0.0, 1.0)[..., None]

    c1_arr = np.array(c1, dtype=np.float32)
    c2_arr = np.array(c2, dtype=np.float32)
    c3_arr = np.array(c3, dtype=np.float32)
    base = c1_arr * (1.0 - mid) + c2_arr * mid
    rgb = base * (1.0 - dark) + c3_arr * dark
    alpha = np.full((size, size, 1), 255, dtype=np.float32)
    rgba = np.concatenate((rgb, alpha), axis=2).astype(np.uint8)
    img = Image.fromarray(rgba, "RGBA")

    # Subtle vignette.
    vignette = Image.new("L", (size, size), 0)
    vd = ImageDraw.Draw(vignette)
    inset = int(size * 0.04)
    vd.ellipse((inset, inset, size - inset, size - inset), fill=170)
    vignette = vignette.filter(ImageFilter.GaussianBlur(int(size * 0.18)))
    dark_alpha = Image.eval(vignette, lambda a: min(72, round((255 - a) * 0.45)))
    dark_layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    dark_layer.putalpha(dark_alpha)
    img.alpha_composite(dark_layer)

    mask = rounded_rect_mask(size, int(size * 0.225))
    img.putalpha(mask)
    return img


def draw_tunnel(draw: ImageDraw.ImageDraw, size: int) -> None:
    # Broad tunnel mouth, then a dark inner cut for depth.
    outer = [
        (0.18 * size, 0.675 * size),
        (0.35 * size, 0.38 * size),
        (0.62 * size, 0.38 * size),
        (0.83 * size, 0.675 * size),
    ]
    inner = [
        (0.235 * size, 0.665 * size),
        (0.385 * size, 0.47 * size),
        (0.605 * size, 0.47 * size),
        (0.775 * size, 0.665 * size),
    ]
    draw.line(outer, fill=(255, 255, 255, 82), width=int(size * 0.126), joint="curve")
    draw.line(inner, fill=(2, 6, 23, 188), width=int(size * 0.058), joint="curve")


def draw_lens(layer: Image.Image, size: int) -> None:
    draw = ImageDraw.Draw(layer)
    cx, cy, r = int(size * 0.488), int(size * 0.515), int(size * 0.235)
    rim = int(size * 0.050)

    # Handle shadow and handle.
    draw.line(
        (cx + int(r * 0.67), cy + int(r * 0.70), int(size * 0.835), int(size * 0.845)),
        fill=(2, 6, 23, 142),
        width=int(size * 0.086),
    )
    draw.line(
        (cx + int(r * 0.68), cy + int(r * 0.72), int(size * 0.835), int(size * 0.845)),
        fill=(180, 238, 255, 246),
        width=int(size * 0.071),
    )

    bbox = (cx - r, cy - r, cx + r, cy + r)
    draw.ellipse(bbox, fill=(2, 6, 23, 230), outline=(232, 252, 255, 255), width=rim)
    draw.ellipse(
        (cx - r + rim, cy - r + rim, cx + r - rim, cy + r - rim),
        fill=(4, 18, 42, 220),
    )

    # Inner scan glow.
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse(
        (cx - int(r * 0.45), cy - int(r * 0.45), cx + int(r * 0.45), cy + int(r * 0.45)),
        fill=(56, 189, 248, 190),
    )
    glow = glow.filter(ImageFilter.GaussianBlur(int(size * 0.018)))
    layer.alpha_composite(glow)

    draw.ellipse(
        (cx - int(r * 0.43), cy - int(r * 0.43), cx + int(r * 0.43), cy + int(r * 0.43)),
        fill=(56, 189, 248, 218),
    )
    draw.ellipse(
        (cx - int(r * 0.18), cy - int(r * 0.18), cx + int(r * 0.18), cy + int(r * 0.18)),
        fill=(186, 230, 253, 245),
    )
    draw.ellipse(
        (cx - int(r * 0.53), cy - int(r * 0.62), cx - int(r * 0.20), cy - int(r * 0.30)),
        fill=(255, 255, 255, 90),
    )


def render_icon(size: int) -> Image.Image:
    scale = 4 if size <= 256 else 2
    canvas_size = size * scale
    img = gradient_background(canvas_size)

    shadow = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    sd = ImageDraw.Draw(shadow)
    sd.ellipse(
        (
            int(canvas_size * 0.24),
            int(canvas_size * 0.30),
            int(canvas_size * 0.81),
            int(canvas_size * 0.87),
        ),
        fill=(0, 0, 0, 155),
    )
    shadow = shadow.filter(ImageFilter.GaussianBlur(int(canvas_size * 0.035)))
    img.alpha_composite(shadow)

    art = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(art)
    draw_tunnel(draw, canvas_size)
    draw_lens(art, canvas_size)
    img.alpha_composite(art)

    # Inner top highlight and bottom shadow for macOS depth.
    overlay = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    od.rounded_rectangle(
        (int(canvas_size * 0.045), int(canvas_size * 0.035), int(canvas_size * 0.955), int(canvas_size * 0.955)),
        radius=int(canvas_size * 0.20),
        outline=(255, 255, 255, 72),
        width=max(1, int(canvas_size * 0.010)),
    )
    od.rectangle((0, int(canvas_size * 0.72), canvas_size, canvas_size), fill=(0, 0, 0, 36))
    overlay.putalpha(Image.composite(overlay.getchannel("A"), Image.new("L", (canvas_size, canvas_size), 0), img.getchannel("A")))
    img.alpha_composite(overlay)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    if shutil.which("iconutil") is None:
        raise SystemExit("iconutil is required on macOS to create .icns files")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    preview = render_icon(1024)
    preview.save(PREVIEW_PATH)

    with tempfile.TemporaryDirectory(prefix="tunnelscope-icon-") as tmp:
        iconset = Path(tmp) / "TunnelScope.iconset"
        iconset.mkdir()
        for key, name in ICONSET_NAMES.items():
            size = 32 if key == 32_000 else 256 if key == 256_000 else 512 if key == 512_000 else key
            render_icon(size).save(iconset / name)

        subprocess.run(
            ["iconutil", "--convert", "icns", "--output", str(ICNS_PATH), str(iconset)],
            check=True,
        )

    print(f"Wrote {ICNS_PATH}")
    print(f"Wrote {PREVIEW_PATH}")


if __name__ == "__main__":
    main()
