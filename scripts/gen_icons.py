#!/usr/bin/env python3
"""Generates the PROVISIONAL "A" app icon: web-wallet/src/assets/icon.svg + PNGs and the Android adaptive-icon foreground.

    pip install pillow && python scripts/gen_icons.py

Replace it with the final artwork when there is one (keep the same file names). Do not use images or logos from third-party series.
"""
import math
import os
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(ROOT, "web-wallet", "src", "assets")
C1, C2 = (0x2B, 0x6C, 0xF6), (0x7A, 0x3F, 0xF2)
# the "A" in a 512x512 box: two legs + crossbar, stroked 44 with round caps and joins
APEX, FOOT_L, FOOT_R, BAR_Y, STROKE = (256, 136), (156, 376), (356, 376), 300, 44
SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2b6cf6"/><stop offset="1" stop-color="#7a3ff2"/></linearGradient></defs>
  <rect width="512" height="512" rx="112" fill="url(#g)"/>
  <path d="M156 376L256 136L356 376M188 300H324" fill="none" stroke="#fff" stroke-width="44" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""
ANDROID = """<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">
    <path android:strokeColor="#FFFFFF" android:strokeWidth="5" android:strokeLineCap="round" android:strokeLineJoin="round" android:fillColor="#00000000"
        android:pathData="M42.5,67.8 L54,40.2 L65.5,67.8 M46.2,59.1 H61.8" />
</vector>
"""


def d_points(scale=1.0, size=512):
    """Points of the letter's centre lines (stamped with round pens), scaled about the centre of the canvas."""
    def seg(a, b, n=240):
        return [(a[0] + (b[0] - a[0]) * t / n, a[1] + (b[1] - a[1]) * t / n) for t in range(n + 1)]
    xl = APEX[0] - (BAR_Y - APEX[1]) / (FOOT_L[1] - APEX[1]) * (APEX[0] - FOOT_L[0])
    xr = 2 * APEX[0] - xl
    pts = seg(FOOT_L, APEX) + seg(APEX, FOOT_R) + seg((xl, BAR_Y), (xr, BAR_Y))
    c = size / 2
    return [(c + (x - c) * scale, c + (y - c) * scale) for x, y in pts]


def render(size, rounded=True, scale=1.0):
    k = 4                                                   # supersampling
    S = size * k
    bg = Image.new("RGBA", (S, S))
    px = bg.load()
    for y in range(S):
        for x in range(S):
            t = (x + y) / (2 * S)
            px[x, y] = tuple(round(a + (b - a) * t) for a, b in zip(C1, C2)) + (255,)
    if rounded:
        mask = Image.new("L", (S, S), 0)
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=112 * S // 512, fill=255)
        bg.putalpha(mask)
    d = ImageDraw.Draw(bg)
    r = STROKE * scale * S / 512 / 2
    for x, y in d_points(scale):
        X, Y = x * S / 512, y * S / 512
        d.ellipse([X - r, Y - r, X + r, Y + r], fill=(255, 255, 255, 255))
    return bg.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    open(os.path.join(ASSETS, "icon.svg"), "w").write(SVG)
    render(512).save(os.path.join(ASSETS, "icon-512.png"))
    render(192).save(os.path.join(ASSETS, "icon-192.png"))
    render(512, rounded=False, scale=0.72).save(os.path.join(ASSETS, "icon-maskable-512.png"))   # content inside the 80% safe zone
    open(os.path.join(ROOT, "android-wallet", "app", "src", "main", "res", "drawable", "ic_launcher_foreground.xml"), "w").write(ANDROID)
    print("icons written")
