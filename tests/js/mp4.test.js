// The MP4 export (static/mp4.js): the file it writes, box by box, and what it asks of the browser's encoder (a stand-in
// here: a real one, and real players, are for a browser).
const test = require("node:test"), assert = require("node:assert");
const page = require("./page.js");
page.load("mp4.js");
const { mp4 } = window;

const CONTAINERS = new Set(["moov", "trak", "mdia", "minf", "dinf", "stbl"]);
function boxes(buf, from = 0, to = buf.length) {   // {name: {at, size, body, kids}}, every length checked
  const out = {}, v = new DataView(buf.buffer, buf.byteOffset);
  let at = from;
  while (at < to) {
    const size = v.getUint32(at), name = String.fromCharCode(...buf.subarray(at + 4, at + 8));
    assert.ok(size >= 8 && at + size <= to, `${name} at ${at}: ${size}`);
    out[name] = { at, size, body: buf.subarray(at + 8, at + size), kids: CONTAINERS.has(name) ? boxes(buf, at + 8, at + size) : null };
    at += size;
  }
  assert.equal(at, to);
  return out;
}
const words = b => { const v = new DataView(b.buffer, b.byteOffset, b.byteLength), out = []; for (let i = 0; i + 4 <= b.length; i += 4) out.push(v.getUint32(i)); return out; };
const chunk = (n, pts, ms, key) => ({ data: new Uint8Array(n).fill(n), pts, ms, key });
const AVCC = Uint8Array.from([1, 0x64, 0, 0x28, 0xff]);

test("the file says where every frame is, and for how long", () => {
  const file = mp4.mux([chunk(50, 0, 500, true), chunk(7, 500, 500, false), chunk(9, 1000, 100, false), chunk(11, 1100, 1000, true)], AVCC, 1200, 800);
  const top = boxes(file), moov = top.moov.kids, trak = moov.trak.kids, stbl = trak.mdia.kids.minf.kids.stbl.kids;
  assert.deepEqual(Object.keys(top), ["ftyp", "moov", "mdat"]);   // (the table of contents first: it plays while it loads)
  assert.equal(words(moov.mvhd.body)[4], 2100);
  assert.deepEqual(words(trak.tkhd.body).slice(-2), [1200 * 65536, 800 * 65536]);
  assert.deepEqual(words(stbl.stts.body), [0, 3, 2, 500, 1, 100, 1, 1000]);
  assert.deepEqual(words(stbl.stss.body), [0, 2, 1, 4]);
  assert.deepEqual(words(stbl.stsz.body), [0, 0, 4, 50, 7, 9, 11]);
  assert.deepEqual(words(stbl.stsc.body), [0, 1, 1, 4, 1]);
  assert.ok(!("ctts" in stbl));
  const [, n, first] = words(stbl.stco.body);
  assert.deepEqual([n, first], [1, top.mdat.at + 8]);
  assert.deepEqual([...file.subarray(first, first + 57)], [...Array(50).fill(50), ...Array(7).fill(7)]);
  const avcc = Buffer.from(stbl.stsd.body).indexOf("avcC");
  assert.deepEqual([...stbl.stsd.body.subarray(avcc + 4, avcc + 9)], [...AVCC]);
});

test("frames that come in another order than they're shown in say by how much", () => {
  const file = mp4.mux([chunk(5, 0, 100, true), chunk(5, 300, 40, false), chunk(5, 100, 200, false)], AVCC, 64, 64);
  const stbl = boxes(file).moov.kids.trak.kids.mdia.kids.minf.kids.stbl.kids;
  assert.deepEqual(words(stbl.stts.body), [0, 3, 1, 100, 1, 200, 1, 40]);   // (as shown: 0, 100, 300)
  assert.deepEqual(words(stbl.ctts.body).map(x => x | 0), [1 << 24, 3, 1, 0, 1, 200, 1, -200]);
});

test("sizes: even, not too tall, and a level that fits", () => {
  assert.deepEqual(mp4.fit(1200, 1207), { k: 1, w: 1200, h: 1208 });
  const tall = mp4.fit(1200, 6000);
  assert.ok(tall.h === 2160 && tall.w === 432);
  for (const [w, h] of [[1200, 5000], [9000, 900], [5001, 5001]]) {
    const f = mp4.fit(w, h);
    assert.ok(f.w % 2 === 0 && f.h % 2 === 0 && f.w <= 4096 && f.h <= 2160 && f.w * f.h <= 36864 * 256, `${w}x${h}`);
  }
  assert.deepEqual([mp4.level(1280, 720), mp4.level(1920, 1080), mp4.level(1200, 2160), mp4.level(4096, 2160)], ["1f", "28", "32", "33"]);
});

// A stand-in for the browser's encoder: gives a small chunk for each frame
function browser({ supports = () => true, fails = null } = {}) {
  const asked = [], frames = [];
  window.VideoFrame = class { constructor(_c, o) { Object.assign(this, o); } close() { this.closed = true; } };
  window.VideoEncoder = class {
    static async isConfigSupported(c) { asked.push(c); return { supported: supports(c) }; }
    constructor(cb) { this.cb = cb; this.encodeQueueSize = 0; }
    configure(c) { this.c = c; }
    encode(f, o) {
      frames.push({ at: f.timestamp, us: f.duration, key: o.keyFrame });
      if (fails) return this.cb.error(fails);
      this.cb.output({ byteLength: 3, timestamp: f.timestamp, type: o.keyFrame ? "key" : "delta", copyTo: d => d.fill(1) },
                     frames.length === 1 ? { decoderConfig: { description: AVCC.buffer } } : {});
    }
    async flush() {}
    close() {}
  };
  return { asked, frames };
}
const bytes = async blob => new Uint8Array(await blob.arrayBuffer());

test("a long frame is stored as several, and the lengths add up", async () => {
  const { frames } = browser(), enc = await mp4.encoder(1200, 800);
  for (const ms of [1500, 150, 150, 1000]) await enc.add(page.canvas(), ms);
  const file = await enc.finish(), top = boxes(await bytes(file));
  assert.equal(file.type, "video/mp4");
  assert.deepEqual(frames.map(f => f.us / 1000), [500, 500, 500, 150, 150, 500, 500]);
  assert.deepEqual(frames.map(f => f.at / 1000), [0, 500, 1000, 1500, 1650, 1800, 2300]);
  assert.equal(frames.filter(f => f.key).length, 1);
  assert.equal(words(top.moov.kids.mvhd.body)[4], 2800);
});

test("the first profile the browser has; without a size that big, one it can do", async () => {
  let b = browser({ supports: c => c.codec.startsWith("avc1.42e0") });
  await mp4.encoder(1200, 800);
  assert.equal(b.asked.length, 3);
  b = browser({ supports: c => c.width * c.height <= 1920 * 1088 });
  const enc = await mp4.encoder(1200, 2100);
  assert.ok(enc.height <= 1920 && enc.width * enc.height <= 8160 * 256 && Math.abs(enc.width / enc.height - 1200 / 2100) < .01);
});

test("why it can't", async () => {
  browser({ supports: () => false });
  await assert.rejects(mp4.encoder(1200, 800), e => /can't encode H.264/.test(e));
  browser({ fails: new Error("the encoder stopped") });
  const enc = await mp4.encoder(1200, 800);
  await enc.add(page.canvas(), 100);
  await assert.rejects(enc.add(page.canvas(), 100), /the encoder stopped/);
  delete window.VideoEncoder;
  window.isSecureContext = false;
  assert.match(mp4.reason(), /HTTPS/);
  window.isSecureContext = true;
  assert.match(mp4.reason(), /no video encoder/);
  await assert.rejects(mp4.encoder(1200, 800), e => /no video encoder/.test(e));
});
