// What a page gives the scripts in bgpcanary/static, as far as their tests need it: no browser, no library.
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");

const listeners = {};
globalThis.window = globalThis;
globalThis.document = {
  currentScript: null, documentElement: {}, hidden: false, head: { appendChild() {} },
  createElement: tag => (tag === "canvas" ? exports.canvas() : {}),
  querySelector: () => null, querySelectorAll: () => [],
  addEventListener: (what, fn) => { (listeners[what] = listeners[what] || []).push(fn); },
};
globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
exports.fire = what => (listeners[what] || []).forEach(fn => fn());

exports.load = name => vm.runInThisContext(
  fs.readFileSync(path.join(__dirname, "..", "..", "bgpcanary", "static", name), "utf8"), { filename: name });

// A canvas that remembers what was written on it (each character 6 px wide)
exports.canvas = () => {
  const said = [], drawn = { said, measureText: s => ({ width: 6 * String(s).length }), fillText: (s, x, y) => said.push({ s: String(s), x, y }) };
  const pen = new Proxy(drawn, { get: (t, k) => (k in t ? t[k] : () => {}), set: (t, k, v) => { t[k] = v; return true; } });
  return { width: 0, height: 0, said, getContext: () => pen };
};
