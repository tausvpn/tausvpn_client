#!/usr/bin/env python3
"""Regenerates the app icons from the 64x64 design in taus-appicon.svg (standard library only).

    python assets/make_icons.py

Writes taus.ico, taus-connected.ico (16..256), taus-512.png, taus-connected-512.png and taus.res
(a compiled resource holding taus.ico as icon group 1, linked into the exes without rc.exe).
Every size is pixel-exact: each rect below is snapped to whole pixels by hand, never resampled.
Copy taus.ico and taus.res to the installer's assets/ afterwards.
"""
import os
import struct
import sys
import zlib

BG = (0x0B, 0x0A, 0x09)
CREAM = (0xF4, 0xEC, 0xDD)
AMBER = (0xF2, 0xA0, 0x3C)  # tokens.json: amber, night

# (stem, bar, foot) as (x, y, w, h). 64 is the design; 16..48 are hand-tuned so strokes stay
# at least 2 px and the t stays centred; larger sizes are exact multiples of 64.
DESIGN = ((29, 12, 6, 34), (19, 20, 26, 6), (35, 40, 12, 6))
TUNED = {
    16: ((7, 3, 2, 9), (5, 5, 6, 2), (9, 10, 3, 2)),
    20: ((9, 4, 2, 10), (6, 6, 8, 2), (11, 12, 4, 2)),
    24: ((11, 4, 2, 13), (7, 7, 10, 2), (13, 15, 5, 2)),
    32: ((15, 6, 3, 17), (10, 10, 13, 3), (18, 20, 6, 3)),
    40: ((18, 8, 4, 21), (12, 13, 16, 4), (22, 25, 7, 4)),
    48: ((22, 9, 4, 26), (14, 15, 20, 4), (26, 31, 9, 4)),
}
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 256)


def rects(size):
    if size in TUNED:
        return TUNED[size]
    k, r = divmod(size, 64)
    assert r == 0, size
    return tuple(tuple(v * k for v in rect) for rect in DESIGN)


def render(size, connected):
    """Top-down RGB rows."""
    px = [[BG] * size for _ in range(size)]
    for rect, colour in zip(rects(size), (CREAM, CREAM, AMBER if connected else CREAM)):
        x, y, w, h = rect
        for row in range(y, y + h):
            px[row][x:x + w] = [colour] * w
    return px


def png(px):
    size = len(px)
    raw = b"".join(b"\0" + bytes(c for p in row for c in p) for row in px)

    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    head = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def bmp(px):
    """An icon DIB: 32-bit BGRA bottom-up, then a (blank) 1-bit AND mask."""
    size = len(px)
    head = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    pixels = b"".join(bytes(b for p in row for b in (p[2], p[1], p[0], 255)) for row in reversed(px))
    return head + pixels + bytes(((size + 31) // 32 * 4) * size)


def images(connected):
    return [(s, png(render(s, connected)) if s == 256 else bmp(render(s, connected))) for s in ICO_SIZES]


def ico(imgs):
    out = struct.pack("<HHH", 0, 1, len(imgs))
    offset = 6 + 16 * len(imgs)
    for s, data in imgs:
        out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return out + b"".join(d for _, d in imgs)


def res_entry(kind, name, data):
    """One .res record: type and name are numeric ids."""
    head = struct.pack("<IIHHHHIHHII", len(data), 32, 0xFFFF, kind, 0xFFFF, name, 0, 0x1030, 0, 0, 0)
    return head + data + bytes(-len(data) % 4)


def res(imgs):
    group = struct.pack("<HHH", 0, 1, len(imgs))
    out = struct.pack("<IIHHHHIHHII", 0, 32, 0xFFFF, 0, 0xFFFF, 0, 0, 0, 0, 0, 0)
    for i, (s, data) in enumerate(imgs, 1):
        group += struct.pack("<BBBBHHIH", s % 256, s % 256, 0, 0, 1, 32, len(data), i)
        out += res_entry(3, i, data)  # RT_ICON
    return out + res_entry(14, 1, group)  # RT_GROUP_ICON, id 1


def main():
    here = os.path.dirname(os.path.abspath(__file__))

    def write(name, data):
        with open(os.path.join(here, name), "wb") as f:
            f.write(data)

    for connected, stem in ((False, "taus"), (True, "taus-connected")):
        imgs = images(connected)
        write(stem + ".ico", ico(imgs))
        write(stem + "-512.png", png(render(512, connected)))
        if not connected:
            write("taus.res", res(imgs))


if __name__ == "__main__":
    sys.exit(main())
