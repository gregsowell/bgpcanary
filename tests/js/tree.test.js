// The path tree (static/replay.js): folding branches, leaving ways in out, the zoomed timeline, and an export's captions.
const test = require("node:test"), assert = require("node:assert");
const page = require("./page.js");
page.load("replay.js");
const { Replay, captions } = window.initTree;

// 20 RIS peers reach AS64500: 12 through AS64496 (8 of them by AS64510, 4 by AS64512), 6 through AS64497 (by AS64511) and
// 2 from a peer at an exchange. At 2000 the 8 behind AS64510 go to AS64511 > AS64497, and come back at 3000.
const PATHS = ["65001 64510 64496 64500", "65002 64512 64496 64500", "65003 64511 64497 64500", "64498 64500", "64510 64511 64497 64500"];
const data = more => ({
  asn: 64500, prefix: "192.0.2.0/24", start: 1000, end: 5000, paths: PATHS, names: { 64496: "UPSTREAM-ONE", 64510: "FAR-AWAY" },
  peers: Array.from({ length: 20 }, (_, i) => ["rrc00", `203.0.113.${i}`, 65001]),
  init: Array.from({ length: 20 }, (_, i) => (i < 8 ? 0 : i < 12 ? 1 : i < 18 ? 2 : 3)),
  updates: [...Array.from({ length: 8 }, (_, i) => [2000 + i, i, 4]), ...Array.from({ length: 8 }, (_, i) => [3000 + i, i, 0])],
  upstreams: [64496, 64497], upstream_neighbors: {}, exchanges: { 64498: "Example-IX" }, events: [], marks: [], ...more });
const tree = (look = {}, more = {}, top = 8) => { const r = new Replay(data(more), "start"); r.build(4, top, "all", look); return r; };
const draw = (r, opts) => { const c = page.canvas(); r.draw(c.getContext("2d"), 1200, opts); return c.said.map(x => x.s); };
const counts = r => r.countsFor(r.cur, r.dchains);
const ONE = "64500>64496", TWO = "64500>64497", X = "64500>x";

test("a folded branch keeps its peers and says how many it hides", () => {
  const open = tree(), shut = tree({ closed: new Set([ONE]) });
  assert.deepEqual(open.shown.get(ONE).children, [`${ONE}>64510`, `${ONE}>64512`]);
  assert.deepEqual(shut.shown.get(ONE).children, []);
  assert.equal(shut.shown.get(ONE).hides, 4);   // (AS64510, AS64512 and the network behind each)
  assert.ok(shut.rows < open.rows);
  assert.equal(counts(shut).get(ONE), 12);
  for (const k of shut.shown.keys()) assert.equal(counts(shut).get(k), counts(open).get(k), k);
  assert.ok(draw(shut).includes("AS64496 UPSTREAM-ONE (4 folded)"));
});

test("only what has something behind it folds, and never you", () => {
  const r = tree();
  assert.equal(r.shown.get("64500").foldable, false);
  assert.equal(r.shown.get(ONE).foldable, true);
  assert.equal(r.shown.get(`${ONE}>64510>65001`).foldable, false);
  assert.equal(tree({ closed: new Set([`${ONE}>64510>65001`, "64500"]) }).rows, r.rows);
});

test("a long list opens in full", () => {
  const many = Array.from({ length: 20 }, (_, i) => `65${100 + i} 64510 64496 64500`);
  const more = { paths: many, init: many.map((_, i) => i), updates: [] }, at = `${ONE}>64510`;
  const short = tree({}, more), long = tree({ opened: new Set([at]) }, more);
  assert.equal(short.shown.get(at).children.length, 9);
  assert.equal(short.shown.get(`${at}>*`).others, 12);
  assert.equal(long.shown.get(at).children.length, 20);
  assert.ok(!long.shown.has(`${at}>*`));
});

test("a way in that's left out leaves everything else as it was", () => {
  const all = tree(), some = tree({ hidden: new Set([TWO]) });
  assert.ok(!some.shown.has(TWO) && some.shown.has(ONE) && some.shown.has(X));
  assert.equal(some.nHidden, 1);
  assert.equal(some.visible(), all.visible());   // (how many see the prefix isn't about what's drawn)
  assert.equal(counts(some).get("64500"), 20);
  const said = draw(some);
  assert.ok(said.some(s => s.endsWith("(1 LEFT OUT)")), said.join(" | "));
  assert.ok(!draw(all).some(s => s.includes("LEFT OUT")));
});

test("when every way in is one that was left out, they're all there", () => {
  const r = tree({ hidden: new Set([ONE, TWO, X, "64500>64499"]) });
  assert.equal(r.nHidden, 0);
  assert.ok(r.ways.length === 3 && r.ways.every(w => !w.hidden && r.shown.has(w.key)));
});

test("a short event without a pin has a mark of its own", () => {
  const events = [{ id: 1, start: 2000, end: 2001, severity: "warning", title: "one" }, { id: 2, start: 4000, end: 4001, severity: "warning", title: "two" }];
  const pin = e => ({ t: e.start, end: e.end, kind: "event", level: e.severity, text: e.title, id: e.id });
  const triangles = (marks, more) => {
    const c = page.canvas(), pen = c.getContext("2d");
    let n = 0;
    pen.closePath = () => n++;
    tree({}, { events, marks, ...more }).draw(pen, 1200);
    return n;
  };
  const none = triangles([], { events: [] });
  assert.deepEqual([triangles([]), triangles([pin(events[1])]), triangles(events.map(pin))].map(n => n - none), [2, 2, 2]);
});

test("the ways in, biggest first, for the tick boxes", () => {
  assert.deepEqual(tree({ hidden: new Set([X]) }).ways, [
    { key: TWO, asn: 64497, max: 14, hidden: false }, { key: ONE, asn: 64496, max: 12, hidden: false }, { key: X, asn: null, max: 2, hidden: true }]);
});

test("a network that moved is still said to have moved when the branch it went to is folded or left out", () => {
  const away = `${ONE}>64510`;
  for (const look of [{}, { closed: new Set([TWO]) }, { hidden: new Set([TWO]) }]) {
    // (AS64510 is behind AS64511 there: it carries what it lost behind AS64496)
    const r = tree(look);
    r.seek(2500);
    assert.ok(draw(r).includes("moved to via AS64511"), JSON.stringify([...Object.keys(look)]));
    assert.deepEqual(r.moved.get(away), { to: "64511", peers: 8 });
  }
});

test("zoomed in, the timeline is that stretch; the tree and the numbers are the same", () => {
  const r = tree();
  assert.deepEqual([r.from, r.to], [1000, 5000]);
  r.seek(2500);
  const before = draw(r);
  r.view = [2400, 3000];
  assert.deepEqual([r.from, r.to], [2400, 3000]);
  const said = draw(r);
  assert.ok(said.includes("zoomed in to 10m 0s"));
  assert.ok(!draw(r, { footer: "bgpcanary" }).includes("zoomed in to 10m 0s"));   // (not on an export's frames)
  const tail = 3;   // (the ends of the timeline, and what's between them)
  assert.deepEqual(said.slice(0, -tail), before.slice(0, 1 - tail));
});

const EVENT = { id: 7, kind: "outage", severity: "critical", title: "It went away", start: 2000, end: 3000 };
const MARKS = [{ t: 1990, end: 2010, kind: "routes", level: "info", text: "8 of 20 RIS peers changed their path" },
               { t: 2100, end: null, kind: "ping", level: "critical", text: "1 of 10 probes got a reply" },
               { t: 3500, end: 9e9, kind: "event", level: "info", text: "Noticed", id: 8 }];

test("what the timeline holds, and what is there at a moment", () => {
  const r = tree({}, { event: EVENT, events: [EVENT, { id: 8, severity: "info", title: "Noticed", start: 3500, end: null }], marks: MARKS });
  assert.deepEqual(r.items().map(i => [i.t, i.end, i.label, i.level, i.id]), [
    [1990, 2010, "Routes", "routes", undefined], [2000, 3000, "This event", "critical", 7], [2100, null, "RIPE Atlas", "critical", undefined],
    [3500, null, "Event", "info", 8]]);   // (an info event counts as the moment it began, and has one entry though it's shaded too)
  assert.deepEqual(r.at(2005, 5).map(i => i.label), ["Routes", "This event"]);
  assert.deepEqual(r.at(2500, 5).map(i => i.label), ["This event"]);
  assert.deepEqual(r.at(3503, 5).map(i => i.id), [8]);
  assert.deepEqual(r.at(1500, 5), []);
});

test("captions: the page's own event first, long enough to read, then what's still going on", () => {
  const items = [{ t: 100, end: 110, level: "routes", text: "routes" }, { t: 102, end: 400, level: "warning", text: "own", own: true },
                 { t: 105, end: null, level: "critical", text: "ping" }, { t: 300, end: null, level: "info", text: "later" }];
  const ts = [90, 108, 120, 130, 140, 310, 320, 330, 340, 410, 420], ms = ts.map(() => 1000);
  assert.deepEqual(captions(items, ts, ms).map(c => c && c.text),
                   [null, "own", "own", "own", "own", "later", "later", "later", "own", "own", "own"]);
  assert.deepEqual(captions([], ts, ms), ts.map(() => null));
});

test("captions: something worse takes over at once, something lesser waits its turn", () => {
  const items = [{ t: 10, end: null, level: "routes", text: "routes" }, { t: 11, end: null, level: "critical", text: "bad" },
                 { t: 12, end: null, level: "info", text: "small" }, { t: 20, end: null, level: "info", text: "after" }];
  const got = captions(items, [0, 10, 11, 12, 13, 14, 20], [500, 500, 1000, 1000, 1000, 1000, 1000]).map(c => c && c.text);
  assert.deepEqual(got, [null, "routes", "bad", "bad", "bad", null, "after"]);
});

test("a frame's caption has room of its own and is cut to the picture", () => {
  const r = tree(), plain = r.size(1200), tall = r.size(1200, { captions: true });
  assert.equal(tall.H - plain.H, 28);
  const cap = { label: "Event", level: "critical", text: "x".repeat(400) };
  const said = draw(r, { footer: "bgpcanary", captions: true, caption: cap });
  assert.ok(said.includes("Event: "));
  const cut = said.find(s => s.startsWith("xxx"));
  assert.ok(cut.endsWith("…") && cut.length * 6 <= 1200 && cut.length > 150);
});

test("an export's frames: both ends exactly, in order, more of them where routes change", () => {
  const ts = tree().frameTimes(80);
  assert.deepEqual([ts.length, ts[0], ts[79]], [80, 1000, 5000]);
  assert.deepEqual(ts, ts.slice().sort((a, b) => a - b));
});
