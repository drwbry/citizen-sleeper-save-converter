#!/usr/bin/env python3
"""Convert Citizen Sleeper saves from PC Game Pass to Steam.

Usage: python convert.py PATH_TO_WGS_FOLDER [OUTPUT_FOLDER]

Needs Python 3.8+ and nothing else. The input folder is only read, never changed.
"""
import base64
import hashlib
import os
import re
import struct
import sys
from pathlib import Path

PASSWORD = b"WakeUpSleeper"
SCENE = "2 - CS - MAIN"
OLD_TYPE = b"System.Collections.Generic.InternalStringComparer"
NEW_TYPE = (b"System.Collections.Generic.GenericEqualityComparer`1[[System.String, mscorlib, "
            b"Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]")
HEADER = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff"

# ---- DES-CBC. Python has no built-in DES, and the game uses it. ----
IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
       59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
       31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
       29, 21, 13, 5, 28, 20, 12, 4]
PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
       26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
       51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
PB = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
FP = [IP.index(i + 1) + 1 for i in range(64)]
SBOX = [
    "e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d",
    "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
    "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c",
    "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
    "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453",
    "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
    "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c",
    "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b",
]


def _sp(i, v):
    x = int(SBOX[i][(((v >> 4) & 2) | (v & 1)) * 16 + ((v >> 1) & 15)], 16) << (28 - 4 * i)
    out = 0
    for p in PB:
        out = (out << 1) | ((x >> (32 - p)) & 1)
    return out


SP = [[_sp(i, v) for v in range(64)] for i in range(8)]


def _subkeys(key):
    bits = [(key[(n - 1) >> 3] >> (7 - ((n - 1) & 7))) & 1 for n in PC1]
    c, d, keys = bits[:28], bits[28:], []
    for n in SHIFTS:
        c, d = c[n:] + c[:n], d[n:] + d[:n]
        k = [(c + d)[p - 1] for p in PC2]
        keys.append([int("".join(map(str, k[i:i + 6])), 2) for i in range(0, 48, 6)])
    return keys


def _permute(x, table):
    out = 0
    for p in table:
        out = (out << 1) | ((x >> (64 - p)) & 1)
    return out


def des_cbc_encrypt(data, key, iv):
    pad = 8 - len(data) % 8
    data += bytes([pad]) * pad
    keys, prev, out = _subkeys(key), int.from_bytes(iv, "big"), []
    for (block,) in struct.iter_unpack(">Q", data):
        x = _permute(block ^ prev, IP)
        l, r = x >> 32, x & 0xFFFFFFFF
        for k in keys:
            w = ((r & 1) << 33) | (r << 1) | (r >> 31)
            f = 0
            for i in range(8):
                f ^= SP[i][((w >> (28 - 4 * i)) & 63) ^ k[i]]
            l, r = r, l ^ f
        prev = _permute((r << 32) | l, FP)
        out.append(prev.to_bytes(8, "big"))
    return b"".join(out)


def encrypt_save(text, iv=None):
    iv = iv or os.urandom(8)
    key = hashlib.pbkdf2_hmac("sha1", PASSWORD, iv, 1000, 8)
    return base64.b64encode(iv + des_cbc_encrypt(text, key, iv))


# ---- Game Pass files ----
def _guid_name(b):
    return (b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]).hex().upper()


def read_container(path):
    """Map each save file name to its data file on disk."""
    data = path.read_bytes()
    count = struct.unpack_from("<I", data, 4)[0] if len(data) >= 8 else 0
    if not count or len(data) < 8 + count * 160:
        raise ValueError("The container file is damaged or in an unknown format.")
    found = {}
    for i in range(count):
        e = data[8 + i * 160:168 + i * 160]
        name = e[:128].decode("utf-16le").split("\0")[0]
        for guid in (e[144:160], e[128:144]):
            if (path.parent / _guid_name(guid)).is_file():
                found[name] = path.parent / _guid_name(guid)
                break
        else:
            if re.fullmatch(r"save_\d+\.dat", name):
                raise ValueError(f"{name} is listed but its data file is missing. Copy the whole wgs folder and try again.")
    return found


def decode_blob(path, what):
    try:
        raw = base64.b64decode(path.read_bytes().strip(), validate=True)
    except ValueError:
        raw = b""
    if not raw.startswith(HEADER):
        raise ValueError(f"{what} is damaged or in an unknown format.")
    return raw


def parse_save_info(b):
    """Read the slot descriptions and language out of the Game Pass saveinfo.dat."""
    p = 17

    def u8():
        nonlocal p
        p += 1
        return b[p - 1]

    def i32():
        nonlocal p
        p += 4
        return struct.unpack_from("<i", b, p - 4)[0]

    def string():
        nonlocal p
        n = shift = 0
        while True:
            c = u8()
            n |= (c & 127) << shift
            shift += 7
            if not c & 128:
                break
        p += n
        if p > len(b):
            raise ValueError("saveinfo.dat is cut short.")
        return b[p - n:p].decode("utf-8")

    def expect(value):
        if u8() != value:
            raise ValueError("saveinfo.dat has an unexpected layout.")

    objects = {}

    def value():
        t = u8()
        if t == 6:
            key = i32()
            objects[key] = string()
            return objects[key]
        if t == 9:
            return ("ref", i32())
        if t == 10:
            return None
        raise ValueError("saveinfo.dat has an unexpected layout.")

    expect(12); i32(); string()
    expect(5); i32(); string()
    names = [string() for _ in range(i32())]
    for t in [u8() for _ in names]:
        if t in (0, 7):
            u8()
        elif t == 3:
            string()
        elif t == 4:
            string(); i32()
    i32()
    fields = {n: value() for n in names}
    while p < len(b):
        t = u8()
        if t == 11:
            break
        if t == 15:
            key, n = i32(), i32()
            expect(1)
            objects[key] = [u8() == 1 for _ in range(n)]
        elif t == 17:
            key, n, items = i32(), i32(), []
            while len(items) < n:
                if b[p] == 13:
                    p += 1
                    items += [None] * u8()
                else:
                    items.append(value())
            objects[key] = items
        elif t == 6:
            key = i32()
            objects[key] = string()
        else:
            raise ValueError("saveinfo.dat has an unexpected layout.")

    def get(x):
        return objects.get(x[1]) if isinstance(x, tuple) else x

    return [get(x) for x in get(fields.get("desc")) or []], get(fields.get("language")) or "Default"


def translate(raw):
    """The Steam build expects a different string comparer type name in the save."""
    old, new = bytes([len(OLD_TYPE)]) + OLD_TYPE, b"\x92\x01" + NEW_TYPE
    if b"PixelCrushers.SavedGameData" not in raw:
        raise ValueError("This doesn't look like a Citizen Sleeper save.")
    if old not in raw and new not in raw:
        raise ValueError("This save uses a layout the converter doesn't know.")
    return raw.replace(old, new)


def convert(wgs):
    """Return [(slots, files)] with one item per Xbox profile found."""
    folders = {}
    for path in Path(wgs).rglob("container.*"):
        if re.fullmatch(r"container\.\d+", path.name):
            folders.setdefault(path.parent, []).append(path)
    results = []
    for _, paths in sorted(folders.items()):
        blobs = read_container(max(paths, key=lambda x: int(x.suffix[1:])))
        names = sorted(n for n in blobs if re.fullmatch(r"save_\d+\.dat", n))
        if not names:
            continue
        descriptions, language = [], "Default"
        if "saveinfo.dat" in blobs:
            # Only labels live here, so a bad saveinfo shouldn't block the save itself.
            try:
                descriptions, language = parse_save_info(decode_blob(blobs["saveinfo.dat"], "saveinfo.dat"))
            except (ValueError, IndexError, struct.error):
                pass
        slots, files = {}, {}
        for name in names:
            slot = int(re.search(r"\d+", name).group())
            label = descriptions[slot - 1] if 0 < slot <= len(descriptions) else None
            slots[slot] = label or "RECOVERED_1"
            files[name] = encrypt_save(base64.b64encode(translate(decode_blob(blobs[name], name))))
        lines = [f"{SCENE}|{slots[i]}" if i in slots else "|" for i in range(max(slots) + 1)]
        files["saveinfo.dat"] = ("\n".join(lines) + f"\nLanguage={language}\n").encode("utf-8")
        results.append((slots, files))
    if not results:
        raise ValueError("No Citizen Sleeper saves found. Point this at the folder named wgs.")
    return results


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__.strip())
    base = Path(sys.argv[2] if len(sys.argv) == 3 else "converted")
    try:
        results = convert(sys.argv[1])
    except (ValueError, OSError) as e:
        sys.exit(f"Error: {e}")
    for n, (slots, files) in enumerate(results, 1):
        out = base / f"profile-{n}" if len(results) > 1 else base
        if any((out / name).exists() for name in files):
            sys.exit(f"Error: {out} already has save files in it. Choose an empty folder.")
        out.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (out / name).write_bytes(data)
        for slot, label in sorted(slots.items()):
            print(f"Slot {slot}: {label}")
        print(f"Saved to {out}")


if __name__ == "__main__":
    main()
