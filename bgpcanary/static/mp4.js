// MP4 export for the path tree: the browser's own H.264 encoder (WebCodecs) makes the video, and this file puts what it
// gives into an .mp4. No library, nothing to download, and nothing leaves the browser.
//   mp4.reason()                      why this browser can't, to follow "No MP4: " ("" when it can, as far as one can
//                                     tell before trying)
//   mp4.encoder(width, height)        a recorder: await add(canvas, ms) for each frame, then await finish() -> Blob
// Browsers only offer the encoder to pages on HTTPS (or localhost), and some have none for H.264: the GIF export works
// everywhere.
(function () {
  const STEP = 500;        // a frame shown for longer is stored as several: players seek and end more exactly
  const TALLEST = 2160;    // a taller picture is scaled down to this: many players and phones refuse a bigger one
  const PROFILES = ["6400", "4d00", "42e0", "4200"];   // H.264 High, Main and Baseline: the first one the browser has

  function reason() {
    if (typeof VideoEncoder !== "undefined" && typeof VideoFrame !== "undefined") return "";
    return window.isSecureContext === false
      ? "this page isn't on HTTPS, and browsers only offer their video encoder there. GIF works everywhere."
      : "this browser has no video encoder for pages (a current Chrome, Edge or Safari has). GIF works everywhere.";
  }

  // The H.264 level a picture needs: by its size in 16x16 blocks, as the standard's table has it
  const level = (w, h) => {
    const mbs = Math.ceil(w / 16) * Math.ceil(h / 16);
    return mbs <= 3600 ? "1f" : mbs <= 8192 ? "28" : mbs <= 22080 ? "32" : "33";
  };
  // Even sizes only (the colour is stored at half the resolution), scaled down when too tall or too many blocks
  const fit = (w, h) => {
    const k = Math.min(1, TALLEST / h, 4096 / w, Math.sqrt(36000 * 256 / (w * h)));
    return { k, w: Math.max(2, Math.round(w * k / 2) * 2), h: Math.max(2, Math.round(h * k / 2) * 2) };
  };

  // ---- The file format (ISO/IEC 14496-12, -14 and -15) is boxes in boxes. Here a box is an array: its four-letter
  // name, then what's in it. A number takes 32 bits (so do the version and flags that many boxes begin with), a string
  // is its letters, an array is a box inside this one, and bytes are bytes.
  const join = pieces => {
    const all = new Uint8Array(pieces.reduce((n, p) => n + p.length, 0));
    pieces.reduce((at, p) => { all.set(p, at); return at + p.length; }, 0);
    return all;
  };
  function bytes(part) {
    if (typeof part === "number") return Uint8Array.of(part >>> 24, part >>> 16, part >>> 8, part);
    if (typeof part === "string") return Uint8Array.from(part, c => c.charCodeAt(0));
    if (!Array.isArray(part)) return part;
    const inside = join(part.map(bytes));
    return join([bytes(inside.length + 4), inside]);   // (a box begins with its length, those 4 bytes included)
  }
  const short = (...numbers) => Uint8Array.from(numbers.flatMap(n => [n >> 8, n]));   // 16 bits each
  const zeros = n => new Uint8Array(n);
  const UPRIGHT = join([0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000].map(bytes));   // the picture as it is
  // A table that says how many samples in a row have a value, and the value: [rows, how many, value, how many, value...]
  const inRuns = values => {
    const rows = [];
    values.forEach((v, i) => { if (i && v === values[i - 1]) rows[rows.length - 2]++; else rows.push(1, v); });
    return [rows.length / 2, ...rows];
  };

  // The movie, from the encoder's chunks in the order it gave them: [{data, key, pts, ms}], times in ms. `avcc`: the
  // encoder's description of itself (its parameter sets), which a player needs before the first frame.
  function mux(chunks, avcc, w, h) {
    const n = chunks.length, total = chunks.reduce((sum, c) => sum + c.ms, 0);
    // Frames are decoded in the order they came. When an encoder shows them in another one, each says by how much.
    const shown = [...chunks].sort((a, b) => a.pts - b.pts), late = chunks.map((c, i) => c.pts - shown[i].pts);
    const keys = chunks.flatMap((c, i) => (c.key ? [i + 1] : []));
    const picture = ["avc1", 0, short(0, 1), zeros(16), short(w, h), 72 << 16, 72 << 16, 0, short(1), zeros(32), short(24, -1), ["avcC", avcc]];
    const contents = framesAt => ["moov",
      ["mvhd", 0, 0, 0, 1000, total, 1 << 16, short(256, 0), zeros(8), UPRIGHT, zeros(24), 2],   // (1000: times are in ms)
      ["trak",
        ["tkhd", 3, 0, 0, 1, 0, total, zeros(16), UPRIGHT, w << 16, h << 16],
        ["mdia",
          ["mdhd", 0, 0, 0, 1000, total, short(0x55c4, 0)],   // (0x55c4: "und", no language)
          ["hdlr", 0, 0, "vide", zeros(12), "video\0"],
          ["minf", ["vmhd", 1, zeros(8)], ["dinf", ["dref", 0, 1, ["url ", 1]]],
            ["stbl",
              ["stsd", 0, 1, picture],
              ["stts", 0, ...inRuns(shown.map(c => c.ms))],
              ...(late.some(x => x) ? [["ctts", 1 << 24, ...inRuns(late)]] : []),
              ["stss", 0, keys.length, ...keys],
              ["stsc", 0, 1, 1, n, 1],   // (every frame in one piece, which begins at framesAt)
              ["stsz", 0, 0, n, ...chunks.map(c => c.data.length)],
              ["stco", 0, 1, framesAt]]]]]];
    // The table of contents comes before the frames, so a player can start while the file is still loading
    const head = bytes(["ftyp", "isom", 512, "isomiso2avc1mp41"]), framesAt = head.length + bytes(contents(0)).length + 8;
    return join([head, bytes(contents(framesAt)), bytes(["mdat", ...chunks.map(c => c.data)])]);
  }

  // What to ask the browser's encoder for at that size; nothing when it does none of the profiles
  async function settings(w, h) {
    const wanted = { width: w, height: h, framerate: 10, bitrate: Math.round(Math.min(12e6, Math.max(2e6, w * h * 2.5))),
                     latencyMode: "quality", avc: { format: "avc" } };
    for (const p of PROFILES) {
      wanted.codec = `avc1.${p}${level(w, h)}`;
      const answer = await VideoEncoder.isConfigSupported(wanted).catch(() => null);
      if (answer && answer.supported) return wanted;
    }
  }

  async function encoder(width, height) {
    if (reason()) throw reason();
    let size = fit(width, height), how = await settings(size.w, size.h);
    if (!how) {   // an encoder that stops at full HD: fit in that
      const k = Math.min(1, Math.sqrt(8160 * 256 / (width * height)), 1920 / width, 1920 / height);
      size = fit(width * k, height * k);
      how = await settings(size.w, size.h);
    }
    if (!how) throw "this browser can't encode H.264 video. GIF works everywhere.";
    const chunks = [], lengths = new Map();   // lengths: {a frame's time: how long it's shown}
    let avcc = null, failed = null, t = 0, frames = 0;
    const take = (chunk, about) => {
      const own = about && about.decoderConfig ? about.decoderConfig.description : null;
      if (own && !avcc) avcc = new Uint8Array(ArrayBuffer.isView(own) ? own.buffer.slice(own.byteOffset, own.byteOffset + own.byteLength) : own.slice(0));
      const c = { data: new Uint8Array(chunk.byteLength), key: chunk.type === "key", pts: Math.round(chunk.timestamp / 1000) };
      chunk.copyTo(c.data);
      chunks.push({ ...c, ms: lengths.get(c.pts) });
    };
    const coder = new VideoEncoder({ output: take, error: e => { failed = e; } });
    coder.configure(how);
    // (a size of its own: the picture is scaled, or a row and a column short of even)
    const scaled = document.createElement("canvas");
    scaled.width = size.w; scaled.height = size.h;
    const ctx = scaled.getContext("2d");
    return {
      width: size.w, height: size.h,
      async add(canvas, ms) {
        ctx.drawImage(canvas, 0, 0, canvas.width, canvas.height, 0, 0, size.w, size.h);
        for (let left = Math.max(1, Math.round(ms)); left > 0;) {
          if (failed) throw failed;
          const part = left > STEP * 1.5 ? STEP : left;
          const frame = new VideoFrame(scaled, { timestamp: t * 1000, duration: part * 1000 });
          lengths.set(t, part);
          coder.encode(frame, { keyFrame: frames++ % 30 === 0 });
          frame.close();
          t += part; left -= part;
          while (coder.encodeQueueSize > 4 && !failed) await new Promise(r => setTimeout(r, 5));
        }
      },
      async finish() {
        await coder.flush();
        if (failed) throw failed;
        coder.close();
        if (!avcc || !chunks.length) throw "the encoder gave no video";
        return new Blob([mux(chunks, avcc, size.w, size.h)], { type: "video/mp4" });
      },
    };
  }

  window.mp4 = { reason, encoder, mux, fit, level };
})();
