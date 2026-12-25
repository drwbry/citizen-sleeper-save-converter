// Converts Citizen Sleeper saves from the PC Game Pass version to the Steam version.
// Works in the browser (window.CSConverter) and in Node (require). No dependencies.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.CSConverter = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const PASSWORD = "WakeUpSleeper";
  const SCENE = "2 - CS - MAIN";
  const OLD_TYPE = "System.Collections.Generic.InternalStringComparer";
  const NEW_TYPE = "System.Collections.Generic.GenericEqualityComparer`1[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]";

  // ---- bytes ----
  const latin1 = (b) => {
    let s = "";
    for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
    return s;
  };
  const toBytes = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase();

  // ---- DES-CBC (WebCrypto has no DES, and the game uses it) ----
  const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
  const FP = IP.map((_, i) => IP.indexOf(i + 1) + 1);
  const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
  const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
  const PB = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
  const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
  const SBOX = [
    "e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d",
    "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
    "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c",
    "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
    "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453",
    "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
    "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c",
    "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b",
  ].map((s) => Array.from(s, (c) => parseInt(c, 16)));
  const SP = SBOX.map((box, i) => Array.from({ length: 64 }, (_, v) => {
    const row = ((v >> 4) & 2) | (v & 1);
    const x = (box[row * 16 + ((v >> 1) & 15)] << (28 - 4 * i)) >>> 0;
    let out = 0;
    for (let j = 0; j < 32; j++) if ((x >>> (32 - PB[j])) & 1) out |= 1 << (31 - j);
    return out >>> 0;
  }));

  function subkeys(key) {
    const bit = (n) => (key[(n - 1) >> 3] >> (7 - ((n - 1) & 7))) & 1;
    let cd = PC1.map(bit);
    return SHIFTS.map((n) => {
      const c = cd.slice(0, 28), d = cd.slice(28);
      cd = c.slice(n).concat(c.slice(0, n), d.slice(n), d.slice(0, n));
      const k = PC2.map((p) => cd[p - 1]);
      return Array.from({ length: 8 }, (_, i) => k.slice(i * 6, i * 6 + 6).reduce((a, b) => a * 2 + b, 0));
    });
  }

  function permute64(hi, lo, table) {
    let a = 0, b = 0;
    for (let i = 0; i < 64; i++) {
      const p = table[i] - 1;
      const v = p < 32 ? (hi >>> (31 - p)) & 1 : (lo >>> (63 - p)) & 1;
      if (v) { if (i < 32) a |= 1 << (31 - i); else b |= 1 << (63 - i); }
    }
    return [a, b];
  }

  function desBlock(hi, lo, keys) {
    let [l, r] = permute64(hi, lo, IP);
    for (const k of keys) {
      let f = 0;
      for (let i = 0; i < 8; i++) {
        const n = (4 * i + 31) & 31;
        const rot = n ? (r << n) | (r >>> (32 - n)) : r;
        f ^= SP[i][(rot >>> 26) ^ k[i]];
      }
      [l, r] = [r, l ^ f];
    }
    return permute64(r, l, FP);
  }

  function desCbcEncrypt(data, key, iv) {
    const pad = 8 - (data.length % 8);
    const buf = new Uint8Array(data.length + pad).fill(pad);
    buf.set(data);
    const view = new DataView(buf.buffer), ivv = new DataView(iv.buffer, iv.byteOffset, 8);
    let a = ivv.getInt32(0), b = ivv.getInt32(4);
    const keys = subkeys(key);
    for (let i = 0; i < buf.length; i += 8) {
      [a, b] = desBlock(a ^ view.getInt32(i), b ^ view.getInt32(i + 4), keys);
      view.setInt32(i, a); view.setInt32(i + 4, b);
    }
    return buf;
  }

  async function encryptSave(text, iv) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("This browser can't encrypt here. Open the page over https, or use the Python script.");
    iv = iv || globalThis.crypto.getRandomValues(new Uint8Array(8));
    const base = await subtle.importKey("raw", toBytes(PASSWORD), "PBKDF2", false, ["deriveBits"]);
    const key = new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-1", salt: iv, iterations: 1000 }, base, 64));
    const body = desCbcEncrypt(toBytes(text), key, iv);
    const all = new Uint8Array(8 + body.length);
    all.set(iv); all.set(body, 8);
    return btoa(latin1(all));
  }

  // ---- Game Pass files ----
  // container.N: uint32 version, uint32 count, then 160-byte entries:
  // a 64-character UTF-16 name followed by two GUIDs, either of which can name the data file.
  function guidName(b) {
    return hex([b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], ...b.subarray(8, 16)]);
  }
  function readContainer(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const count = bytes.length >= 8 ? view.getUint32(4, true) : 0;
    if (!count || bytes.length < 8 + count * 160) throw new Error("The container file is damaged or in an unknown format.");
    return Array.from({ length: count }, (_, i) => {
      const at = 8 + i * 160;
      let name = "";
      for (let j = 0; j < 64; j++) {
        const c = view.getUint16(at + j * 2, true);
        if (!c) break;
        name += String.fromCharCode(c);
      }
      return { name, files: [guidName(bytes.subarray(at + 144, at + 160)), guidName(bytes.subarray(at + 128, at + 144))] };
    });
  }

  function decodeBlob(bytes, what) {
    let raw;
    try { raw = atob(latin1(bytes).trim()); } catch (e) { raw = ""; }
    if (!raw.startsWith("\x00\x01\x00\x00\x00\xff\xff\xff\xff")) throw new Error(what + " is damaged or in an unknown format.");
    return raw;
  }

  // Reads the used / description / language fields out of the Game Pass saveinfo.dat.
  function parseSaveInfo(raw) {
    const b = toBytes(raw), v = new DataView(b.buffer);
    let p = 17;
    const u8 = () => b[p++];
    const i32 = () => { p += 4; return v.getInt32(p - 4, true); };
    const str = () => {
      let n = 0, s = 0, c;
      do { c = u8(); n |= (c & 127) << s; s += 7; } while (c & 128);
      p += n;
      if (p > b.length) throw new Error("saveinfo.dat is cut short.");
      return new TextDecoder().decode(b.subarray(p - n, p));
    };
    const objects = {};
    const value = () => {
      const t = u8();
      if (t === 6) { const id = i32(); return (objects[id] = str()); }
      if (t === 9) return { ref: i32() };
      if (t === 10) return null;
      throw new Error("saveinfo.dat has an unexpected layout.");
    };
    if (u8() !== 12) throw new Error("saveinfo.dat has an unexpected layout.");
    i32(); str();
    if (u8() !== 5) throw new Error("saveinfo.dat has an unexpected layout.");
    i32(); str();
    const names = Array.from({ length: i32() }, str);
    const types = names.map(u8);
    types.forEach((t) => { if (t === 0 || t === 7) u8(); else if (t === 3) str(); else if (t === 4) { str(); i32(); } });
    i32();
    const fields = {};
    names.forEach((n) => { fields[n] = value(); });
    while (p < b.length) {
      const t = u8();
      if (t === 11) break;
      if (t === 15) {
        const id = i32(), n = i32();
        if (u8() !== 1) throw new Error("saveinfo.dat has an unexpected layout.");
        objects[id] = Array.from({ length: n }, () => u8() === 1);
      } else if (t === 17) {
        const id = i32(), n = i32(), list = [];
        while (list.length < n) {
          if (b[p] === 13) { p++; for (let k = u8(); k > 0; k--) list.push(null); }
          else list.push(value());
        }
        objects[id] = list;
      } else if (t === 6) { const id = i32(); objects[id] = str(); }
      else throw new Error("saveinfo.dat has an unexpected layout.");
    }
    const get = (x) => (x && typeof x === "object" && "ref" in x ? objects[x.ref] : x);
    return { descriptions: (get(fields.desc) || []).map(get), language: get(fields.language) || "Default" };
  }

  // The Steam build expects a different string comparer type name in the save.
  function translate(raw) {
    const old = String.fromCharCode(OLD_TYPE.length) + OLD_TYPE;
    const fresh = "\x92\x01" + NEW_TYPE;
    if (!raw.includes("PixelCrushers.SavedGameData")) throw new Error("This doesn't look like a Citizen Sleeper save.");
    if (!raw.includes(old) && !raw.includes(fresh)) throw new Error("This save uses a layout the converter doesn't know.");
    return raw.split(old).join(fresh);
  }

  function buildSaveInfo(slots, language) {
    const last = Math.max(...slots.map((s) => s.slot));
    let out = "";
    for (let i = 0; i <= last; i++) {
      const s = slots.find((x) => x.slot === i);
      out += s ? SCENE + "|" + s.description + "\n" : "|\n";
    }
    return out + "Language=" + language + "\n";
  }

  // files: [{ path, bytes: async () => Uint8Array }]
  // Returns one entry per Xbox profile found: { slots: [{slot, description}], files: [{name, text}] }
  async function convert(files) {
    const dirs = new Map();
    for (const f of files) {
      const parts = f.path.replace(/\\/g, "/").split("/");
      const name = parts.pop(), dir = parts.join("/");
      if (!dirs.has(dir)) dirs.set(dir, new Map());
      dirs.get(dir).set(name.toUpperCase(), f);
    }
    const results = [];
    let containers = 0;
    for (const dir of dirs.values()) {
      const newest = [...dir.keys()].filter((n) => /^CONTAINER\.\d+$/.test(n))
        .sort((a, b) => b.split(".")[1] - a.split(".")[1])[0];
      if (!newest) continue;
      containers++;
      const blobs = {};
      for (const e of readContainer(await dir.get(newest).bytes())) {
        const f = e.files.map((n) => dir.get(n)).find(Boolean);
        if (f) blobs[e.name] = f;
        else if (/^save_\d+\.dat$/.test(e.name)) throw new Error(e.name + " is listed but its data file is missing. Copy the whole wgs folder and try again.");
      }
      const names = Object.keys(blobs).filter((n) => /^save_\d+\.dat$/.test(n)).sort();
      if (!names.length) continue;
      let info = { descriptions: [], language: "Default" };
      if (blobs["saveinfo.dat"]) {
        // Only labels live here, so a bad saveinfo shouldn't block the save itself.
        try { info = parseSaveInfo(decodeBlob(await blobs["saveinfo.dat"].bytes(), "saveinfo.dat")); } catch (e) { /* use defaults */ }
      }
      const slots = [], out = [];
      for (const name of names) {
        const slot = Number(name.match(/\d+/)[0]);
        const raw = translate(decodeBlob(await blobs[name].bytes(), name));
        slots.push({ slot, description: info.descriptions[slot - 1] || "RECOVERED_1" });
        out.push({ name, text: await encryptSave(btoa(raw)) });
      }
      out.push({ name: "saveinfo.dat", text: buildSaveInfo(slots, info.language) });
      results.push({ slots, files: out });
    }
    if (!results.length) {
      throw new Error(containers ? "No Citizen Sleeper saves in that folder. Is it the wgs folder from the right game?"
        : "That doesn't look like a wgs folder. Pick the folder named wgs itself.");
    }
    return results;
  }

  // ---- minimal ZIP (stored, no compression) ----
  function crc32(b) {
    let c = -1;
    for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0); }
    return ~c >>> 0;
  }
  function zip(files) {
    const parts = [], central = [];
    let offset = 0;
    for (const f of files) {
      const name = new TextEncoder().encode(f.name), data = new TextEncoder().encode(f.text);
      const h = new DataView(new ArrayBuffer(26));
      h.setUint16(0, 20, true); h.setUint16(8, 0x21, true);
      h.setUint32(10, crc32(data), true); h.setUint32(14, data.length, true); h.setUint32(18, data.length, true);
      h.setUint16(22, name.length, true);
      const head = new Uint8Array(h.buffer);
      parts.push(toBytes("PK\x03\x04"), head, name, data);
      const tail = new DataView(new ArrayBuffer(14));
      tail.setUint32(10, offset, true);
      central.push(toBytes("PK\x01\x02\x14\x00"), head, new Uint8Array(tail.buffer), name);
      offset += 30 + name.length + data.length;
    }
    const size = central.reduce((n, p) => n + p.length, 0);
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x504b0506); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
    end.setUint32(12, size, true); end.setUint32(16, offset, true);
    const all = [...parts, ...central, new Uint8Array(end.buffer)];
    const out = new Uint8Array(all.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of all) { out.set(p, at); at += p.length; }
    return out;
  }

  return { convert, zip, encryptSave, desCbcEncrypt, parseSaveInfo };
});
