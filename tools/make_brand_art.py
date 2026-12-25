#!/usr/bin/env python3
"""Write the Sentinel Monolith brand assets and installer artwork.

Canonical vectors land in assets/logo/. Raster installer art lands in
native/installer/art/. Geometry is flat (no glow, no blur) so the mark
stays readable at 16 px.
"""
from __future__ import annotations

import argparse
import struct
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
LOGO = ROOT / "assets" / "logo"
ART = ROOT / "native" / "installer" / "art"

NAVY = "#0A101D"
NAVY_RGB = (10, 16, 29)
WORD_LIGHT = "#0F172A"
CYAN = "#0EA5E9"
CYAN_RGB = (14, 165, 233)
CYAN_DEEP = "#0284C7"
PLATINUM = "#CBD5E1"
PLATINUM_BRIGHT = "#E2E8F0"
PLATINUM_BRIGHT_RGB = (226, 232, 240)
SLATE = "#334155"
WHITE = "#FFFFFF"
WHITE_RGB = (255, 255, 255)

LEFT_BRACKET = [
    (248, 28), (76, 128), (76, 232), (100, 256), (76, 280), (76, 384),
    (248, 484), (248, 448), (112, 368), (112, 280), (128, 256), (112, 232),
    (112, 144), (248, 64),
]
RIGHT_BRACKET = [
    (264, 28), (436, 128), (436, 232), (412, 256), (436, 280), (436, 384),
    (264, 484), (264, 448), (400, 368), (400, 280), (384, 256), (400, 232),
    (400, 144), (264, 64),
]
CROSS_CYAN = [(220, 232), (340, 232), (220, 280)]
CROSS_RIGHT = [(340, 232), (340, 280), (220, 280)]

ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)


def _hex(color: str) -> tuple[int, int, int]:
    color = color.lstrip("#")
    return tuple(int(color[i:i + 2], 16) for i in (0, 2, 4))


def _poly(points) -> str:
    return " ".join(f"{x},{y}" for x, y in points)


def mark_svg(*, variant: str = "dark", title_id: str = "t", background: str | None = None) -> str:
    right = PLATINUM if variant == "dark" else SLATE
    h_right = PLATINUM_BRIGHT if variant == "dark" else WORD_LIGHT
    bg = f'  <rect width="512" height="512" fill="{background}"/>\n' if background else ""
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-labelledby="{title_id}">
  <title id="{title_id}">Halvard Sentinel Monolith</title>
{bg}  <polygon fill="{CYAN}" points="{_poly(LEFT_BRACKET)}"/>
  <polygon fill="{right}" points="{_poly(RIGHT_BRACKET)}"/>
  <rect x="172" y="156" width="48" height="200" fill="{CYAN}"/>
  <rect x="292" y="156" width="48" height="200" fill="{h_right}"/>
  <polygon fill="{CYAN}" points="{_poly(CROSS_CYAN)}"/>
  <polygon fill="{h_right}" points="{_poly(CROSS_RIGHT)}"/>
</svg>
'''


def _mark_group(variant: str, x: float, y: float, scale: float) -> str:
    right = PLATINUM if variant == "dark" else SLATE
    h_right = PLATINUM_BRIGHT if variant == "dark" else WORD_LIGHT
    return f'''  <g transform="translate({x} {y}) scale({scale})">
    <polygon fill="{CYAN}" points="{_poly(LEFT_BRACKET)}"/>
    <polygon fill="{right}" points="{_poly(RIGHT_BRACKET)}"/>
    <rect x="172" y="156" width="48" height="200" fill="{CYAN}"/>
    <rect x="292" y="156" width="48" height="200" fill="{h_right}"/>
    <polygon fill="{CYAN}" points="{_poly(CROSS_CYAN)}"/>
    <polygon fill="{h_right}" points="{_poly(CROSS_RIGHT)}"/>
  </g>'''


def logo_svg(*, variant: str = "dark") -> str:
    if variant == "dark":
        bg, word, sub, mark = NAVY, WHITE, CYAN, "dark"
    else:
        bg, word, sub, mark = WHITE, WORD_LIGHT, CYAN_DEEP, "light"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1180 300" role="img" aria-labelledby="t d">
  <title id="t">Halvard, Corporate Assurance</title>
  <desc id="d">The Halvard Sentinel Monolith mark followed by the name and descriptor.</desc>
  <rect width="1180" height="300" fill="{bg}"/>
{_mark_group(mark, 28, 22, 0.5)}
  <text x="320" y="168" font-family="Inter, 'Segoe UI', 'Helvetica Neue', Arial, sans-serif" font-size="92" font-weight="700" letter-spacing="10" fill="{word}">HALVARD</text>
  <text x="322" y="222" font-family="Inter, 'Segoe UI', 'Helvetica Neue', Arial, sans-serif" font-size="28" font-weight="600" letter-spacing="8" fill="{sub}">CORPORATE ASSURANCE</text>
</svg>
'''


def _font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "/usr/share/fonts/truetype/macos/Inter-Bold.ttf" if bold else "/usr/share/fonts/truetype/macos/Inter-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
    ]
    for path in candidates:
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def draw_mark(size: int, *, variant: str = "dark", background: tuple[int, int, int] | None = NAVY_RGB) -> Image.Image:
    scale = size / 512
    img = Image.new("RGBA", (size, size), (*background, 255) if background else (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    right = _hex(PLATINUM if variant == "dark" else SLATE)
    h_right = _hex(PLATINUM_BRIGHT if variant == "dark" else WORD_LIGHT)

    def sp(points):
        return [(x * scale, y * scale) for x, y in points]

    draw.polygon(sp(LEFT_BRACKET), fill=_hex(CYAN))
    draw.polygon(sp(RIGHT_BRACKET), fill=right)
    draw.rectangle([172 * scale, 156 * scale, 220 * scale, 356 * scale], fill=_hex(CYAN))
    draw.rectangle([292 * scale, 156 * scale, 340 * scale, 356 * scale], fill=h_right)
    draw.polygon(sp(CROSS_CYAN), fill=_hex(CYAN))
    draw.polygon(sp(CROSS_RIGHT), fill=h_right)
    return img


def draw_logo(width: int = 1180, height: int = 300, *, variant: str = "dark") -> Image.Image:
    bg = NAVY_RGB if variant == "dark" else WHITE_RGB
    word = WHITE_RGB if variant == "dark" else _hex(WORD_LIGHT)
    sub = _hex(CYAN if variant == "dark" else CYAN_DEEP)
    img = Image.new("RGB", (width, height), bg)
    mark = draw_mark(int(height * 0.86), variant=variant, background=bg).convert("RGB")
    img.paste(mark, (28, (height - mark.size[1]) // 2))
    draw = ImageDraw.Draw(img)
    draw.text((320, 78), "HALVARD", font=_font(92, True), fill=word)
    draw.text((322, 188), "CORPORATE ASSURANCE", font=_font(28, True), fill=sub)
    return img


def _png_bytes(img: Image.Image) -> bytes:
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def write_ico(path: Path, master: Image.Image) -> None:
    pngs = []
    for size in ICO_SIZES:
        pngs.append(_png_bytes(master.resize((size, size), Image.Resampling.LANCZOS)))
    offset = 6 + 16 * len(ICO_SIZES)
    out = BytesIO()
    out.write(struct.pack("<HHH", 0, 1, len(ICO_SIZES)))
    for size, data in zip(ICO_SIZES, pngs):
        dim = 0 if size >= 256 else size
        out.write(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    for data in pngs:
        out.write(data)
    path.write_bytes(out.getvalue())


def write_banner(path: Path, preview: Path, mark: Image.Image) -> None:
    img = Image.new("RGB", (493, 58), NAVY_RGB)
    icon = mark.resize((50, 50), Image.Resampling.LANCZOS).convert("RGB")
    img.paste(icon, (428, 4))
    draw = ImageDraw.Draw(img)
    draw.text((12, 6), "HALVARD GUARD", font=_font(18, True), fill=WHITE_RGB)
    draw.text((14, 34), "CORPORATE ASSURANCE", font=_font(11, True), fill=CYAN_RGB)
    img.save(path, format="BMP")
    img.save(preview, format="PNG")


def write_dialog(path: Path, preview: Path, mark: Image.Image) -> None:
    img = Image.new("RGB", (493, 312), WHITE_RGB)
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, 163, 311], fill=NAVY_RGB)
    icon = mark.resize((132, 132), Image.Resampling.LANCZOS).convert("RGB")
    img.paste(icon, (16, 36))
    title = "HALVARD"
    sub = "CORPORATE ASSURANCE"
    title_font = _font(16, True)
    sub_font = _font(10, True)
    tw = draw.textlength(title, font=title_font)
    sw = draw.textlength(sub, font=sub_font)
    draw.text(((164 - tw) / 2, 184), title, font=title_font, fill=WHITE_RGB)
    draw.text(((164 - sw) / 2, 210), sub, font=sub_font, fill=CYAN_RGB)
    img.save(path, format="BMP")
    img.save(preview, format="PNG")


def write_svgs() -> None:
    LOGO.mkdir(parents=True, exist_ok=True)
    dark_mark = mark_svg(variant="dark")
    (LOGO / "halvard-mark.svg").write_text(dark_mark, encoding="utf-8")
    (LOGO / "halvard-mark-v2.svg").write_text(dark_mark, encoding="utf-8")
    (LOGO / "halvard-mark-light.svg").write_text(mark_svg(variant="light"), encoding="utf-8")
    dark_logo = logo_svg(variant="dark")
    (LOGO / "halvard-logo.svg").write_text(dark_logo, encoding="utf-8")
    (LOGO / "halvard-logo-v2.svg").write_text(dark_logo, encoding="utf-8")
    (LOGO / "halvard-logo-light.svg").write_text(logo_svg(variant="light"), encoding="utf-8")


def write_rasters() -> None:
    LOGO.mkdir(parents=True, exist_ok=True)
    ART.mkdir(parents=True, exist_ok=True)
    mark = draw_mark(512, variant="dark", background=NAVY_RGB)
    mark.convert("RGB").save(LOGO / "halvard-mark.png", format="PNG")
    mark.save(ART / "mark512.png", format="PNG")
    write_ico(ART / "halvard.ico", mark)
    write_banner(ART / "banner.bmp", ART / "banner-preview.png", mark)
    write_dialog(ART / "dialog.bmp", ART / "dialog-preview.png", mark)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--svg-only", action="store_true")
    args = parser.parse_args()
    write_svgs()
    if not args.svg_only:
        write_rasters()
    print("wrote Sentinel Monolith assets")


if __name__ == "__main__":
    main()
