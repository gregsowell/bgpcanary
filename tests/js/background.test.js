// A tab in the background loads nothing (static/app.js, whileVisible); looked at again, it catches up at once.
const test = require("node:test"), assert = require("node:assert"), fs = require("node:fs"), path = require("node:path");
const page = require("./page.js");
const code = fs.readFileSync(path.join(__dirname, "..", "..", "bgpcanary", "static", "app.js"), "utf8")
  .match(/window\.whileVisible = function[\s\S]*?\n\};/)[0];

function clock() {   // a clock and timers that only move when told to
  let now = 0, n = 0;
  const due = new Map();
  return {
    Date: { now: () => now }, setTimeout: (fn, ms) => (due.set(++n, [now + ms, fn]), n), clearTimeout: id => due.delete(id),
    to(t) {
      for (;;) {
        const next = [...due].filter(([, [at]]) => at <= t).sort((a, b) => a[1][0] - b[1][0])[0];
        if (!next) break;
        due.delete(next[0]); now = Math.max(now, next[1][0]); next[1][1]();
      }
      now = t;
    },
  };
}

test("runs on time while it's looked at, not at all in the background, and at once when it's overdue", () => {
  const c = clock(), ran = [], show = v => { document.hidden = !v; page.fire("visibilitychange"); };
  new Function("window", "document", "setTimeout", "clearTimeout", "Date", code)(window, document, c.setTimeout, c.clearTimeout, c.Date);
  window.whileVisible(() => ran.push(c.Date.now() / 1000), 60000);
  c.to(130e3);
  assert.deepEqual(ran, [60, 120]);
  show(false); c.to(140e3); show(true); c.to(179e3);   // (a short look elsewhere changes nothing)
  assert.deepEqual(ran, [60, 120]);
  c.to(181e3);
  assert.deepEqual(ran, [60, 120, 180]);
  show(false); c.to(900e3);
  assert.deepEqual(ran, [60, 120, 180]);
  show(true); c.to(900.1e3);
  assert.deepEqual(ran, [60, 120, 180, 900]);
  c.to(965e3);
  assert.deepEqual(ran, [60, 120, 180, 900, 960]);
});
