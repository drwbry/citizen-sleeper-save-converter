"""Checks both converters against made-up Game Pass folders. No real saves are used.

Run: python -m unittest discover tests     (needs Node and `pip install cryptography`)
"""
import base64, hashlib, io, json, struct, subprocess, sys, tempfile, unittest, uuid, zipfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, modes
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import convert as py

HEAD = b"\0\1\0\0\0\xff\xff\xff\xff\1\0\0\0\0\0\0\0"
JS = """
const fs=require('fs'),path=require('path'),c=require(process.argv[1]+'/converter.js');
const walk=d=>fs.readdirSync(d,{withFileTypes:true}).flatMap(e=>e.isDirectory()?walk(path.join(d,e.name)):[path.join(d,e.name)]);
c.convert(walk(process.argv[2]).map(p=>({path:p,bytes:async()=>new Uint8Array(fs.readFileSync(p))}))).then(r=>
 console.log(JSON.stringify(r.map(x=>({files:x.files,zip:Buffer.from(c.zip(x.files)).toString('base64')})))),
 e=>{console.error(e.message);process.exit(1)});
"""


def s(t):
    b = t.encode()
    n, out = len(b), b""
    while n > 127:
        out += bytes([n & 127 | 128]); n >>= 7
    return out + bytes([n]) + b


def i(n): return struct.pack("<i", n)


def save(tag):
    return (HEAD + b"\x05" + s("PixelCrushers.SavedGameData") + s(py.OLD_TYPE.decode()) + b"\x08"
            + tag.encode() * 500 + s(py.OLD_TYPE.decode()) + b"\x0b")


def info(descs, lang="Default"):
    out = HEAD + b"\x0c" + i(2) + s("Assembly") + b"\x05" + i(1) + s("SavedGameInfo") + i(3)
    out += s("slotused") + s("desc") + s("language") + bytes([7, 6, 1, 1]) + i(2)
    out += b"\x09" + i(3) + b"\x09" + i(4) + b"\x06" + i(5) + s(lang)
    out += b"\x0f" + i(3) + i(3) + b"\1" + bytes(d is not None for d in descs) + b"\x11" + i(4) + i(3)
    nulls = 0
    for n, d in enumerate(list(descs) + ["end"]):
        if d is None:
            nulls += 1; continue
        if nulls:
            out += b"\x0a" if nulls == 1 else b"\x0d" + bytes([nulls]); nulls = 0
        if n < len(descs):
            out += b"\x06" + i(6 + n) + s(d)
    return out + b"\x0b"


def build(root, blobs, number=1, profile="000A_0001"):
    d = root / "wgs" / profile / "ABCD"
    d.mkdir(parents=True, exist_ok=True)
    c = struct.pack("<II", 4, len(blobs))
    for name, raw in blobs.items():
        g = uuid.uuid4()
        (d / g.hex.upper()).write_bytes(base64.b64encode(raw))
        c += name.encode("utf-16le").ljust(128, b"\0") + g.bytes_le * 2
    (d / f"container.{number}").write_bytes(c)
    return d


def decrypt(text):
    """Independent decryption that follows the game's own steps."""
    d = base64.b64decode(text, validate=True)
    key = hashlib.pbkdf2_hmac("sha1", b"WakeUpSleeper", d[:8], 1000, 8)
    x = Cipher(TripleDES(key * 3), modes.CBC(d[:8])).decryptor()
    out = x.update(d[8:]) + x.finalize()
    assert 1 <= out[-1] <= 8 and out.endswith(bytes([out[-1]]) * out[-1])
    return base64.b64decode(out[:-out[-1]], validate=True)


class Tests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.dir = Path(t.name)

    def js(self, ok=True):
        r = subprocess.run(["node", "-e", JS, str(ROOT), str(self.dir)], capture_output=True, text=True)
        self.assertEqual(r.returncode == 0, ok, r.stderr)
        return json.loads(r.stdout) if ok else r.stderr

    def both(self):
        a = [{n: b for n, b in f.items()} for _, f in py.convert(self.dir)]
        j = self.js()
        b = [{f["name"]: f["text"].encode() for f in r["files"]} for r in j]
        for r, files in zip(j, b):
            z = zipfile.ZipFile(io.BytesIO(base64.b64decode(r["zip"])))
            self.assertIsNone(z.testzip())
            self.assertEqual({n: z.read(n) for n in z.namelist()}, files)
        return a, b

    def check(self, files, tags, saveinfo):
        self.assertEqual(files["saveinfo.dat"].decode(), saveinfo)
        self.assertEqual(set(files), {"saveinfo.dat", *tags})
        for name, tag in tags.items():
            raw = decrypt(files[name])
            self.assertEqual(raw, save(tag).replace(s(py.OLD_TYPE.decode()), s(py.NEW_TYPE.decode())))

    def test_one_slot(self):
        build(self.dir, {"save_1.dat": save("a"), "saveinfo.dat": info(["MACHINIST_17", None, None])})
        for r in self.both():
            self.check(r[0], {"save_1.dat": "a"}, "|\n2 - CS - MAIN|MACHINIST_17\nLanguage=Default\n")

    def test_gap_between_slots(self):
        build(self.dir, {"save_1.dat": save("a"), "save_3.dat": save("ccc"), "saveinfo.dat": info(["OPERATOR_2", None, "EXTRACTOR_9"], "fr")})
        for r in self.both():
            self.check(r[0], {"save_1.dat": "a", "save_3.dat": "ccc"},
                       "|\n2 - CS - MAIN|OPERATOR_2\n|\n2 - CS - MAIN|EXTRACTOR_9\nLanguage=fr\n")

    def test_newest_container_wins(self):
        build(self.dir, {"save_1.dat": save("old")}, 9)
        build(self.dir, {"save_1.dat": save("new")}, 10)
        for r in self.both():
            self.check(r[0], {"save_1.dat": "new"}, "|\n2 - CS - MAIN|RECOVERED_1\nLanguage=Default\n")

    def test_two_profiles(self):
        build(self.dir, {"save_1.dat": save("a")})
        build(self.dir, {"save_2.dat": save("b")}, profile="000B_0001")
        for r in self.both():
            self.assertEqual(sorted(n for f in r for n in f), ["save_1.dat", "save_2.dat", "saveinfo.dat", "saveinfo.dat"])

    def fails(self, words):
        with self.assertRaisesRegex(ValueError, words):
            py.convert(self.dir)
        self.assertRegex(self.js(False), words)

    def test_damaged_save(self):
        build(self.dir, {"save_1.dat": b"nope"}); self.fails("damaged")

    def test_wrong_game(self):
        build(self.dir, {"save_1.dat": HEAD + b"SomethingElse"}); self.fails("doesn't look like")

    def test_missing_data_file(self):
        d = build(self.dir, {"save_1.dat": save("a")})
        next(f for f in d.iterdir() if len(f.name) == 32).unlink(); self.fails("missing")

    def test_empty_folder(self):
        with self.assertRaises(ValueError):
            py.convert(self.dir)
        self.js(False)


if __name__ == "__main__":
    unittest.main()
