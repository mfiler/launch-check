// Readers for the file formats inside built apps: zip archives, Apple property lists (XML and binary),
// Android binary XML (AXML in an APK, protobuf in an AAB), ELF shared libraries and DEX bytecode.
// Each reader takes a Buffer and returns plain data. None of them runs code from the file.
import { inflateRawSync } from 'node:zlib';

// ---------- zip ----------

// Returns Map<name, { method, size, dataOffset, read() }>. Supports zip64 offsets and sizes.
export function readZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('Not a zip file (no end of central directory).');
  let count = buf.readUInt16LE(eocd + 10);
  let cdOffset = buf.readUInt32LE(eocd + 16);
  if ((count === 0xffff || cdOffset === 0xffffffff) && eocd >= 20 && buf.readUInt32LE(eocd - 20) === 0x07064b50) {
    const z64 = Number(buf.readBigUInt64LE(eocd - 20 + 8));
    count = Number(buf.readBigUInt64LE(z64 + 32));
    cdOffset = Number(buf.readBigUInt64LE(z64 + 48));
  }
  const entries = new Map();
  let p = cdOffset;
  for (let n = 0; n < count && buf.readUInt32LE(p) === 0x02014b50; n++) {
    const method = buf.readUInt16LE(p + 10);
    let compSize = buf.readUInt32LE(p + 20);
    let size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28), extraLen = buf.readUInt16LE(p + 30), commentLen = buf.readUInt16LE(p + 32);
    let local = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
    // Zip64 extra field: only the values stored as 0xffffffff appear, in this order.
    for (let e = p + 46 + nameLen; e + 4 <= p + 46 + nameLen + extraLen;) {
      const id = buf.readUInt16LE(e), len = buf.readUInt16LE(e + 2);
      if (id === 1) {
        let q = e + 4;
        if (size === 0xffffffff) { size = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (compSize === 0xffffffff) { compSize = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (local === 0xffffffff) local = Number(buf.readBigUInt64LE(q));
      }
      e += 4 + len;
    }
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/') || buf.readUInt32LE(local) !== 0x04034b50) continue;
    const dataOffset = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    const raw = () => buf.subarray(dataOffset, dataOffset + compSize);
    entries.set(name, { method, size, dataOffset, read: () => method === 0 ? raw() : method === 8 ? inflateRawSync(raw()) : Buffer.alloc(0) });
  }
  return entries;
}

// ---------- Apple property lists ----------

export function parsePlist(buf) {
  if (buf.subarray(0, 6).toString('latin1') === 'bplist') return parseBplist(buf);
  return parseXmlPlist(buf.toString('utf8'));
}

const unescapeXml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&amp;/g, '&');

export function parseXmlPlist(text) {
  const start = text.indexOf('<plist');
  if (start < 0) throw new Error('Not a property list.');
  const tokens = [...text.slice(start).matchAll(/<(\/?)([a-zA-Z]+)\s*[^>]*?(\/?)>|([^<]+)/g)];
  let i = 0;
  const next = () => tokens[i++];
  const textUntilClose = () => { let s = ''; while (i < tokens.length && tokens[i][4] !== undefined) s += tokens[i++][4]; i++; return unescapeXml(s); };
  const value = () => {
    let t = next();
    while (t && (t[4] !== undefined || t[2] === 'plist')) t = next();
    if (!t || t[1]) return undefined;
    const [, , tag, selfClose] = t;
    if (tag === 'true' || tag === 'false') { if (!selfClose) i++; return tag === 'true'; }
    if (selfClose) return tag === 'dict' ? {} : tag === 'array' ? [] : '';
    if (tag === 'dict') {
      const out = {};
      for (;;) {
        let k = next();
        while (k && k[4] !== undefined) k = next();
        if (!k || k[1]) return out;
        out[textUntilClose()] = value();
      }
    }
    if (tag === 'array') {
      const out = [];
      for (;;) {
        while (tokens[i] && tokens[i][4] !== undefined) i++;
        if (!tokens[i] || tokens[i][1]) { i++; return out; }
        out.push(value());
      }
    }
    const s = textUntilClose();
    if (tag === 'integer') return Number(s);
    if (tag === 'real') return parseFloat(s);
    if (tag === 'data') return Buffer.from(s.replace(/\s+/g, ''), 'base64');
    return s;
  };
  return value();
}

export function parseBplist(buf) {
  const t = buf.length - 32;
  const offSize = buf[t + 6], refSize = buf[t + 7];
  const numObjects = Number(buf.readBigUInt64BE(t + 8)), top = Number(buf.readBigUInt64BE(t + 16)), tableAt = Number(buf.readBigUInt64BE(t + 24));
  const uint = (at, n) => { let v = 0; for (let k = 0; k < n; k++) v = v * 256 + buf[at + k]; return v; };
  const offsets = Array.from({ length: numObjects }, (_, k) => uint(tableAt + k * offSize, offSize));
  const seen = new Set();
  const obj = (ref) => {
    if (seen.has(ref)) throw new Error('Property list refers to itself.');
    seen.add(ref);
    try { return read(offsets[ref]); } finally { seen.delete(ref); }
  };
  const read = (at) => {
    const marker = buf[at], type = marker >> 4, info = marker & 0xf;
    if (type === 0) return info === 9 ? true : info === 8 ? false : null;
    const lengthAt = () => {
      if (info !== 0xf) return [info, at + 1];
      const n = 1 << (buf[at + 1] & 0xf);
      return [uint(at + 2, n), at + 2 + n];
    };
    if (type === 1) { const n = 1 << info; return n === 8 ? Number(buf.readBigInt64BE(at + 1)) : uint(at + 1, n); }
    if (type === 2) return info === 2 ? buf.readFloatBE(at + 1) : buf.readDoubleBE(at + 1);
    if (type === 3) return new Date((978307200 + buf.readDoubleBE(at + 1)) * 1000);
    const [len, body] = lengthAt();
    if (type === 4) return buf.subarray(body, body + len);
    if (type === 5) return buf.toString('latin1', body, body + len);
    if (type === 6) return Buffer.from(buf.subarray(body, body + len * 2)).swap16().toString('utf16le');
    if (type === 8) return uint(at + 1, info + 1);
    if (type === 0xa) return Array.from({ length: len }, (_, k) => obj(uint(body + k * refSize, refSize)));
    if (type === 0xd) {
      const out = {};
      for (let k = 0; k < len; k++) out[obj(uint(body + k * refSize, refSize))] = obj(uint(body + (len + k) * refSize, refSize));
      return out;
    }
    throw new Error(`Unknown property list object type 0x${marker.toString(16)}.`);
  };
  return obj(top);
}

// ---------- Android binary XML ----------

// Both readers return { name, attrs: { name: value }, children: [] } for the root element.
// Attribute values become strings, numbers or booleans. References (@string/x) stay as '@0x7f...'.

// Android framework attribute ids, for APKs whose shrinker removed the attribute name strings.
const ANDROID_ATTR = { 0x01010003: 'name', 0x01010006: 'permission', 0x01010007: 'readPermission', 0x01010008: 'writePermission', 0x0101000f: 'debuggable', 0x01010010: 'exported', 0x0101020c: 'minSdkVersion', 0x01010270: 'targetSdkVersion', 0x010104ec: 'usesCleartextTraffic', 0x01010527: 'networkSecurityConfig', 0x0101021b: 'versionCode', 0x0101021c: 'versionName' };

export function parseAxml(buf) {
  if (buf.readUInt16LE(0) !== 0x0003) throw new Error('Not an Android binary XML file.');
  let strings = [];
  let resIds = [];
  const root = { children: [] };
  const stack = [root];
  for (let p = buf.readUInt16LE(2); p + 8 <= buf.length;) {
    const type = buf.readUInt16LE(p), headerSize = buf.readUInt16LE(p + 2), size = buf.readUInt32LE(p + 4);
    if (size < 8) break;
    if (type === 0x0001) strings = stringPool(buf, p);
    else if (type === 0x0180) resIds = Array.from({ length: (size - headerSize) / 4 }, (_, k) => buf.readUInt32LE(p + headerSize + k * 4));
    else if (type === 0x0102) {
      const ext = p + headerSize;
      const attrStart = buf.readUInt16LE(ext + 8), attrSize = buf.readUInt16LE(ext + 10), attrCount = buf.readUInt16LE(ext + 12);
      const el = { name: strings[buf.readUInt32LE(ext + 4)], attrs: {}, children: [] };
      for (let k = 0; k < attrCount; k++) {
        const a = ext + attrStart + k * attrSize;
        const nameIdx = buf.readUInt32LE(a + 4);
        const name = strings[nameIdx] || ANDROID_ATTR[resIds[nameIdx]] || `0x${(resIds[nameIdx] ?? 0).toString(16)}`;
        const raw = buf.readInt32LE(a + 8), dataType = buf[a + 15], data = buf.readUInt32LE(a + 16);
        el.attrs[name] = dataType === 0x03 ? strings[data] : dataType === 0x12 ? data !== 0 : dataType === 0x10 ? data | 0 : dataType === 0x11 ? data
          : dataType === 0x01 ? `@0x${data.toString(16)}` : raw >= 0 ? strings[raw] : data;
      }
      stack.at(-1).children.push(el);
      stack.push(el);
    } else if (type === 0x0103 && stack.length > 1) stack.pop();
    p += size;
  }
  return root.children[0];
}

function stringPool(buf, p) {
  const count = buf.readUInt32LE(p + 8), utf8 = (buf.readUInt32LE(p + 16) & 0x100) !== 0, base = p + buf.readUInt32LE(p + 20);
  const out = [];
  for (let k = 0; k < count; k++) {
    let s = base + buf.readUInt32LE(p + buf.readUInt16LE(p + 2) + k * 4);
    if (utf8) {
      s += buf[s] & 0x80 ? 2 : 1; // length in UTF-16 units, not needed
      let len = buf[s];
      if (len & 0x80) { len = ((len & 0x7f) << 8) | buf[s + 1]; s += 2; } else s += 1;
      out.push(buf.toString('utf8', s, s + len));
    } else {
      let len = buf.readUInt16LE(s);
      if (len & 0x8000) { len = ((len & 0x7fff) << 16) | buf.readUInt16LE(s + 2); s += 4; } else s += 2;
      out.push(buf.toString('utf16le', s, s + len * 2));
    }
  }
  return out;
}

// An AAB stores manifests as aapt2 protobuf XmlNode messages (Resources.proto).
export function parseProtoXml(buf) {
  const fields = (b) => {
    const out = [];
    for (let p = 0; p < b.length;) {
      let [key, q] = varint(b, p);
      const field = key >>> 3, wire = key & 7;
      if (wire === 0) { const [v, r] = varint(b, q); out.push([field, v]); p = r; } else if (wire === 2) { const [len, r] = varint(b, q); out.push([field, b.subarray(r, r + len)]); p = r + len; } else if (wire === 5) { out.push([field, b.readUInt32LE(q)]); p = q + 4; } else if (wire === 1) { p = q + 8; } else throw new Error('Unsupported protobuf wire type.');
    }
    return out;
  };
  const str = (v) => Buffer.isBuffer(v) ? v.toString('utf8') : '';
  const prim = (b) => {
    for (const [f, v] of fields(b)) {
      if (f === 8) return v !== 0;
      if (f === 6) return v | 0;
      if (f === 7) return v;
    }
    return undefined;
  };
  const item = (b) => {
    for (const [f, v] of fields(b)) {
      if (f === 7) return prim(v);
      if (f === 1) { const id = fields(v).find(([g]) => g === 1)?.[1]; return id ? `@0x${id.toString(16)}` : undefined; }
    }
    return undefined;
  };
  const element = (b) => {
    const el = { name: '', attrs: {}, children: [] };
    for (const [f, v] of fields(b)) {
      if (f === 3) el.name = str(v);
      else if (f === 4) {
        let name = '', value = '', compiled, resId = 0;
        for (const [g, w] of fields(v)) {
          if (g === 2) name = str(w); else if (g === 3) value = str(w); else if (g === 5) resId = w; else if (g === 6) compiled = item(w);
        }
        name ||= ANDROID_ATTR[resId] ?? `0x${resId.toString(16)}`;
        el.attrs[name] = compiled !== undefined ? compiled : /^-?\d+$/.test(value) ? Number(value) : value === 'true' ? true : value === 'false' ? false : value;
      } else if (f === 5) {
        const child = fields(v).find(([g]) => g === 1);
        if (child) el.children.push(element(child[1]));
      }
    }
    return el;
  };
  const top = fields(buf).find(([f]) => f === 1);
  if (!top) throw new Error('Not an aapt2 protobuf XML file.');
  return element(top[1]);
}

function varint(b, p) {
  let v = 0, mul = 1;
  for (;;) { const byte = b[p++]; v += (byte & 0x7f) * mul; if (!(byte & 0x80)) return [v, p]; mul *= 128; }
}

// ---------- ELF ----------

// The smallest p_align over PT_LOAD segments, which is the page size the library supports.
export function elfLoadAlignment(buf) {
  if (buf.length < 52 || buf.readUInt32BE(0) !== 0x7f454c46) throw new Error('Not an ELF file.');
  const is64 = buf[4] === 2, le = buf[5] === 1;
  const u16 = (o) => le ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const u32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const u64 = (o) => Number(le ? buf.readBigUInt64LE(o) : buf.readBigUInt64BE(o));
  const phoff = is64 ? u64(0x20) : u32(0x1c), phentsize = u16(is64 ? 0x36 : 0x2a), phnum = u16(is64 ? 0x38 : 0x2c);
  let min = Infinity;
  for (let k = 0; k < phnum; k++) {
    const h = phoff + k * phentsize;
    if (u32(h) !== 1) continue; // PT_LOAD
    min = Math.min(min, is64 ? u64(h + 48) : u32(h + 28));
  }
  return { machine: u16(0x12), loadAlign: min === Infinity ? null : min };
}

// ---------- DEX ----------

// Class names the DEX file defines, as descriptors such as "com/facebook/FacebookSdk".
export function dexClasses(buf) {
  if (buf.toString('latin1', 0, 4) !== 'dex\n') throw new Error('Not a DEX file.');
  const stringIdsOff = buf.readUInt32LE(0x3c), typeIdsOff = buf.readUInt32LE(0x44);
  const classDefsSize = buf.readUInt32LE(0x60), classDefsOff = buf.readUInt32LE(0x64);
  const out = [];
  for (let k = 0; k < classDefsSize; k++) {
    const typeIdx = buf.readUInt32LE(classDefsOff + k * 32);
    const stringIdx = buf.readUInt32LE(typeIdsOff + typeIdx * 4);
    let [, p] = varint(buf, buf.readUInt32LE(stringIdsOff + stringIdx * 4));
    const end = buf.indexOf(0, p);
    const d = buf.toString('utf8', p, end);
    if (d.startsWith('L') && d.endsWith(';')) out.push(d.slice(1, -1));
  }
  return out;
}
