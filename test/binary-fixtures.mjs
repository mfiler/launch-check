// Builds tiny but real built-app files in code: zip archives holding binary XML, property lists, ELF
// libraries and DEX files. ipa(), apk() and aab() write one to a temporary file and run the real collector.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { collectBinary } from '../collect-binary.mjs';

const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = (buf) => { let c = 0xffffffff; for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

// files: { name: Buffer | string | { data, store, align } }. align pads the local header so the data starts on that boundary.
export function zip(files) {
  const parts = [], central = [];
  let offset = 0;
  for (const [name, spec] of Object.entries(files)) {
    const { data: raw, store = false, align = 0 } = Buffer.isBuffer(spec) || typeof spec === 'string' ? { data: spec } : spec;
    const data = Buffer.from(raw);
    const body = store ? data : deflateRawSync(data);
    const nameBuf = Buffer.from(name);
    let pad = 0;
    if (align) pad = (align - ((offset + 30 + nameBuf.length + 4) % align)) % align + 4;
    const extra = pad ? Buffer.concat([u16(0xd935), u16(pad - 4), Buffer.alloc(pad - 4)]) : Buffer.alloc(0);
    const fields = [u16(20), u16(0x0800), u16(store ? 0 : 8), u16(0), u16(0x21), u32(crc32(data)), u32(body.length), u32(data.length), u16(nameBuf.length)];
    parts.push(Buffer.concat([u32(0x04034b50), ...fields, u16(extra.length), nameBuf, extra, body]));
    central.push(Buffer.concat([u32(0x02014b50), u16(20), ...fields, u16(0), u16(0), u16(0), u16(0), u32(0), u32(offset), nameBuf]));
    offset += parts.at(-1).length;
  }
  const cd = Buffer.concat(central);
  return Buffer.concat([...parts, cd, u32(0x06054b50), u16(0), u16(0), u16(central.length), u16(central.length), u32(cd.length), u32(offset), u16(0)]);
}

// ---------- Apple property lists ----------

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
export function xmlPlist(obj) {
  const v = (x) => x === true ? '<true/>' : x === false ? '<false/>' : typeof x === 'number' ? `<integer>${x}</integer>`
    : Array.isArray(x) ? `<array>${x.map(v).join('')}</array>`
    : typeof x === 'object' ? `<dict>${Object.entries(x).map(([k, y]) => `<key>${esc(k)}</key>${v(y)}`).join('')}</dict>` : `<string>${esc(x)}</string>`;
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">${v(obj)}</plist>\n`;
}

export function bplist(obj) {
  const objects = [];
  const add = (x) => {
    const at = objects.length;
    objects.push(null);
    if (x === true || x === false) objects[at] = Buffer.from([x ? 0x09 : 0x08]);
    else if (typeof x === 'number') { const b = Buffer.alloc(9); b[0] = 0x13; b.writeBigInt64BE(BigInt(x), 1); objects[at] = b; } else if (typeof x === 'string') {
      const ascii = /^[\x00-\x7f]*$/.test(x);
      const body = ascii ? Buffer.from(x, 'latin1') : Buffer.from(x, 'utf16le').swap16();
      objects[at] = Buffer.concat([lenMarker(ascii ? 0x50 : 0x60, x.length), body]);
    } else if (Array.isArray(x)) {
      const refs = x.map(add);
      objects[at] = Buffer.concat([lenMarker(0xa0, refs.length), ...refs.map(ref16)]);
    } else {
      const keys = Object.keys(x).map(add), vals = Object.values(x).map(add);
      objects[at] = Buffer.concat([lenMarker(0xd0, keys.length), ...keys.map(ref16), ...vals.map(ref16)]);
    }
    return at;
  };
  const ref16 = (r) => Buffer.from([r >> 8, r & 0xff]);
  const lenMarker = (type, n) => n < 15 ? Buffer.from([type | n]) : Buffer.from([type | 0xf, 0x11, n >> 8, n & 0xff]);
  add(obj);
  const head = Buffer.from('bplist00', 'latin1');
  const offsets = [];
  let pos = head.length;
  for (const o of objects) { offsets.push(pos); pos += o.length; }
  const table = Buffer.concat(offsets.map((o) => { const b = Buffer.alloc(4); b.writeUInt32BE(o); return b; }));
  const trailer = Buffer.alloc(32);
  trailer[6] = 4; trailer[7] = 2;
  trailer.writeBigUInt64BE(BigInt(objects.length), 8);
  trailer.writeBigUInt64BE(0n, 16);
  trailer.writeBigUInt64BE(BigInt(pos), 24);
  return Buffer.concat([head, ...objects, table, trailer]);
}

// A signed CMS envelope stand-in: DER-looking bytes around the XML property list, as in embedded.mobileprovision.
export const mobileprovision = (obj) => Buffer.concat([Buffer.from([0x30, 0x82, 0x2a, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48]), Buffer.from(xmlPlist(obj)), Buffer.from([0xa0, 0x82, 0x0b, 0x00, 0x30])]);

// ---------- Android ----------

// el: { name, attrs: { name: string | number | boolean }, children: [] }. stripNames blanks attribute
// names and relies on the resource map, as shrunk release builds do.
const ATTR_IDS = { name: 0x01010003, permission: 0x01010006, debuggable: 0x0101000f, exported: 0x01010010, minSdkVersion: 0x0101020c, targetSdkVersion: 0x01010270, usesCleartextTraffic: 0x010104ec };
export function axml(root, { stripNames = false } = {}) {
  const attrNames = [];
  const walk = (el) => { for (const k of Object.keys(el.attrs ?? {})) if (ATTR_IDS[k] && !attrNames.includes(k)) attrNames.push(k); (el.children ?? []).forEach(walk); };
  walk(root);
  const strings = attrNames.map((n) => stripNames ? '' : n);
  const idx = (s) => { let i = strings.indexOf(s, attrNames.length); if (i < 0) { strings.push(s); i = strings.length - 1; } return i; };
  const attrIdx = (k) => ATTR_IDS[k] ? attrNames.indexOf(k) : idx(k);
  const chunks = [];
  const emit = (el) => {
    const attrs = Object.entries(el.attrs ?? {}).map(([k, v]) => {
      const [type, data, raw] = typeof v === 'boolean' ? [0x12, v ? 0xffffffff : 0, -1] : typeof v === 'number' ? [0x10, v, -1] : [0x03, idx(String(v)), idx(String(v))];
      return Buffer.concat([u32(0xffffffff), u32(attrIdx(k)), u32(raw), u16(8), Buffer.from([0, type]), u32(data)]);
    });
    const ext = Buffer.concat([u32(0xffffffff), u32(idx(el.name)), u16(20), u16(20), u16(attrs.length), u16(0), u16(0), u16(0), ...attrs]);
    chunks.push(Buffer.concat([u16(0x0102), u16(16), u32(16 + ext.length), u32(1), u32(0xffffffff), ext]));
    (el.children ?? []).forEach(emit);
    chunks.push(Buffer.concat([u16(0x0103), u16(16), u32(24), u32(1), u32(0xffffffff), u32(0xffffffff), u32(idx(el.name))]));
  };
  emit(root);
  const data = strings.map((s) => Buffer.concat([u16(s.length), Buffer.from(s, 'utf16le'), u16(0)]));
  const offs = [];
  let o = 0;
  for (const d of data) { offs.push(o); o += d.length; }
  let body = Buffer.concat([...offs.map(u32), ...data]);
  body = Buffer.concat([body, Buffer.alloc((4 - (body.length % 4)) % 4)]);
  const pool = Buffer.concat([u16(0x0001), u16(28), u32(28 + body.length), u32(strings.length), u32(0), u32(0), u32(28 + offs.length * 4), u32(0), body]);
  const map = Buffer.concat([u16(0x0180), u16(8), u32(8 + attrNames.length * 4), ...attrNames.map((k) => u32(ATTR_IDS[k]))]);
  const all = Buffer.concat([pool, map, ...chunks]);
  return Buffer.concat([u16(0x0003), u16(8), u32(8 + all.length), all]);
}

// The same tree as an aapt2 protobuf XmlNode, the manifest format inside an .aab.
export function protoXml(root) {
  const varint = (n) => { const out = []; do { let b = n % 128; n = Math.floor(n / 128); if (n) b |= 0x80; out.push(b); } while (n); return Buffer.from(out); };
  const field = (num, payload) => Buffer.concat([varint((num << 3) | 2), varint(payload.length), payload]);
  const vfield = (num, v) => Buffer.concat([varint(num << 3), varint(v)]);
  const element = (el) => {
    const attrs = Object.entries(el.attrs ?? {}).map(([k, v]) => {
      const head = [field(2, Buffer.from(k)), ...(ATTR_IDS[k] ? [vfield(5, ATTR_IDS[k])] : [])];
      if (typeof v === 'string') return field(4, Buffer.concat([...head, field(3, Buffer.from(v))]));
      const prim = typeof v === 'boolean' ? vfield(8, v ? 1 : 0) : vfield(6, v);
      return field(4, Buffer.concat([...head, field(6, field(7, prim))]));
    });
    const kids = (el.children ?? []).map((c) => field(5, field(1, element(c))));
    return Buffer.concat([field(3, Buffer.from(el.name)), ...attrs, ...kids]);
  };
  return field(1, element(root));
}

// A 64-bit little-endian ELF shared library with one PT_LOAD segment per alignment given.
export function elf(aligns = [0x4000, 0x4000], machine = 0xb7) {
  const head = Buffer.alloc(64);
  head.writeUInt32BE(0x7f454c46, 0);
  head[4] = 2; head[5] = 1; head[6] = 1;
  head.writeUInt16LE(3, 0x10);
  head.writeUInt16LE(machine, 0x12);
  head.writeBigUInt64LE(64n, 0x20);
  head.writeUInt16LE(64, 0x34);
  head.writeUInt16LE(56, 0x36);
  head.writeUInt16LE(aligns.length + 1, 0x38);
  const ph = (type, align) => { const b = Buffer.alloc(56); b.writeUInt32LE(type, 0); b.writeBigUInt64LE(BigInt(align), 48); return b; };
  return Buffer.concat([head, ph(6, 8), ...aligns.map((a) => ph(1, a))]); // a PT_PHDR first, which the check ignores
}

// A DEX file that defines the given classes ("com/example/Main").
export function dex(classes) {
  const n = classes.length;
  const head = Buffer.alloc(0x70);
  head.write('dex\n035\0', 0, 'latin1');
  const stringIdsOff = 0x70, typeIdsOff = stringIdsOff + 4 * n, classDefsOff = typeIdsOff + 4 * n, dataOff = classDefsOff + 32 * n;
  head.writeUInt32LE(n, 0x38); head.writeUInt32LE(stringIdsOff, 0x3c);
  head.writeUInt32LE(n, 0x40); head.writeUInt32LE(typeIdsOff, 0x44);
  head.writeUInt32LE(n, 0x60); head.writeUInt32LE(classDefsOff, 0x64);
  const data = [], stringIds = [];
  let at = dataOff;
  for (const c of classes) {
    const s = Buffer.from(`L${c};`);
    stringIds.push(u32(at));
    data.push(Buffer.concat([Buffer.from([s.length]), s, Buffer.from([0])]));
    at += s.length + 2;
  }
  const classDefs = classes.map((_, k) => Buffer.concat([u32(k), Buffer.alloc(28)]));
  return Buffer.concat([head, ...stringIds, ...classes.map((_, k) => u32(k)), ...classDefs, ...data]);
}

// ---------- whole apps ----------

const withFile = (name, bytes) => {
  const dir = mkdtempSync(join(tmpdir(), 'bin-case-'));
  try { const f = join(dir, name); writeFileSync(f, bytes); return collectBinary(f); } finally { rmSync(dir, { recursive: true, force: true }); }
};

const manifestTree = ({ pkg = 'com.shop.app', targetSdk = 36, permissions = [], application = {}, components = [] }) => ({
  name: 'manifest', attrs: { package: pkg, versionName: '1.0' },
  children: [
    { name: 'uses-sdk', attrs: { minSdkVersion: 24, targetSdkVersion: targetSdk } },
    ...permissions.map((p) => ({ name: 'uses-permission', attrs: { name: p } })),
    { name: 'application', attrs: application, children: [
      { name: 'activity', attrs: { name: 'com.shop.app.MainActivity', exported: true }, children: [
        { name: 'intent-filter', attrs: {}, children: [{ name: 'action', attrs: { name: 'android.intent.action.MAIN' } }, { name: 'category', attrs: { name: 'android.intent.category.LAUNCHER' } }] },
      ] },
      ...components,
    ] },
  ],
});

// opts: manifest options above, plus libs { 'arm64-v8a/libx.so': { aligns, store, align } }, classes [], stripNames.
export function apk(opts = {}) {
  const files = { 'AndroidManifest.xml': axml(manifestTree(opts), { stripNames: opts.stripNames }), 'classes.dex': dex(['com/shop/app/MainActivity', ...(opts.classes ?? [])]) };
  for (const [path, lib] of Object.entries(opts.libs ?? {})) files[`lib/${path}`] = { data: elf(lib.aligns), store: lib.store, align: lib.align };
  return withFile('app-release.apk', zip(files));
}

export function aab(opts = {}) {
  const files = { 'base/manifest/AndroidManifest.xml': protoXml(manifestTree(opts)), 'base/dex/classes.dex': dex(['com/shop/app/MainActivity', ...(opts.classes ?? [])]), 'BundleConfig.pb': Buffer.alloc(4) };
  for (const [path, lib] of Object.entries(opts.libs ?? {})) files[`base/lib/${path}`] = elf(lib.aligns);
  return withFile('app-release.aab', zip(files));
}

// opts: info (Info.plist keys), binaryPlist, profile (embedded.mobileprovision plist), appManifest,
// frameworks { Name: { privacyManifest } }, exe (main executable bytes as a string).
export function ipa(opts = {}) {
  const base = 'Payload/Shop.app/';
  const info = { CFBundleIdentifier: 'com.shop.app', CFBundleExecutable: 'Shop', CFBundleDisplayName: 'Shop', CFBundleShortVersionString: '1.0', ...opts.info };
  const files = { [`${base}Info.plist`]: opts.binaryPlist ? bplist(info) : xmlPlist(info), [`${base}Shop`]: Buffer.from(`\xcf\xfa\xed\xfe${opts.exe ?? ''}`, 'latin1') };
  if (opts.appManifest !== false) files[`${base}PrivacyInfo.xcprivacy`] = xmlPlist({ NSPrivacyTracking: false });
  if (opts.profile !== null) files[`${base}embedded.mobileprovision`] = mobileprovision(opts.profile ?? { Name: 'Shop App Store', Entitlements: { 'get-task-allow': false } });
  for (const [name, fw] of Object.entries(opts.frameworks ?? {})) {
    files[`${base}Frameworks/${name}.framework/${name}`] = Buffer.from('\xcf\xfa\xed\xfe', 'latin1');
    if (fw.privacyManifest) files[`${base}Frameworks/${name}.framework/PrivacyInfo.xcprivacy`] = xmlPlist({ NSPrivacyTracking: false });
  }
  return withFile('Shop.ipa', zip(files));
}
