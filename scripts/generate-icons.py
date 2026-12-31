#!/usr/bin/env python3
"""Generate crisp branded TelTelDrive icons (shield + cloud + lock motif)."""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "src-tauri" / "icons"
OUT.mkdir(parents=True, exist_ok=True)

def render_icon(size: int) -> Image.Image:
    s = 4  # supersampling for smooth anti-aliasing
    w = size * s
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # Rounded dark-navy background tile with subtle teal border
    pad = int(w * 0.04)
    radius = int(w * 0.22)
    d.rounded_rectangle([pad, pad, w - pad, w - pad], radius=radius, fill=(10, 17, 30, 255), outline=(45, 212, 191, 220), width=max(2, int(w * 0.025)))

    # Shield silhouette in electric cyan/blue gradient feel (layered polygons)
    cx = w / 2
    shield_outer = [
        (cx, w * 0.17),
        (w * 0.78, w * 0.26),
        (w * 0.74, w * 0.59),
        (cx, w * 0.84),
        (w * 0.26, w * 0.59),
        (w * 0.22, w * 0.26),
    ]
    d.polygon(shield_outer, fill=(14, 165, 233, 255))

    shield_inner = [
        (cx, w * 0.22),
        (w * 0.72, w * 0.30),
        (w * 0.69, w * 0.57),
        (cx, w * 0.78),
        (w * 0.31, w * 0.57),
        (w * 0.28, w * 0.30),
    ]
    d.polygon(shield_inner, fill=(15, 23, 42, 255))

    # Padlock body inside shield (represents mandatory XChaCha20-Poly1305 encryption)
    shackle_box = [w * 0.39, w * 0.35, w * 0.61, w * 0.54]
    d.arc(shackle_box, start=180, end=360, fill=(45, 212, 191, 255), width=max(3, int(w * 0.045)))

    lock_body = [w * 0.35, w * 0.45, w * 0.65, w * 0.67]
    d.rounded_rectangle(lock_body, radius=int(w * 0.04), fill=(45, 212, 191, 255))

    # Keyhole
    kr = w * 0.036
    d.ellipse([cx - kr, w * 0.525 - kr, cx + kr, w * 0.525 + kr], fill=(10, 17, 30, 255))
    d.rectangle([cx - w * 0.016, w * 0.535, cx + w * 0.016, w * 0.615], fill=(10, 17, 30, 255))

    return img.resize((size, size), Image.Resampling.LANCZOS)

icon_32 = render_icon(32)
icon_128 = render_icon(128)
icon_256 = render_icon(256)
icon_512 = render_icon(512)

icon_32.save(OUT / "32x32.png")
icon_128.save(OUT / "128x128.png")
icon_256.save(OUT / "128x128@2x.png")
icon_512.save(OUT / "icon.png")
icon_256.save(OUT / "icon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("Generated icons in", OUT)
