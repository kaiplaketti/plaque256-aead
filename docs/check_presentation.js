#!/usr/bin/env node
// Optional regression check for the interactive walkthrough (docs/index.html).
// Not part of `make test`; needs Node.js (no packages).
//
// Runs the page's own JavaScript engine (the code before the
// "Automatic SPEC.md zero-input KAT" marker) and checks:
//   1. zero-input permutation vectors (8 and 12 rounds) against SPEC.md,
//      and the copies embedded in the page against SPEC.md;
//   2. every vector of the v0.4.0 LWC KAT files (normal: 8 rounds,
//      extra_safe: 12 rounds): seal gives CT||tag, open returns the plaintext,
//      and open rejects a tag with one flipped bit.
//
// Usage (from the repository root): node docs/check_presentation.js
// Exit status 0 if every check passes, 1 otherwise.
"use strict";
const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const rd = p => fs.readFileSync(path.join(root, p), "utf8");
let failures = 0;
const check = (ok, msg) => {
  console.log(`${ok ? "PASS" : "FAIL"} ${msg}`);
  if (!ok) failures++;
};

const html = rd("docs/index.html");
const MARK = "/* Automatic SPEC.md zero-input KAT";
const scripts = html.split("<script>");
if (scripts.length !== 2 || !scripts[1].includes(MARK)) {
  console.log("FAIL page structure: expected one <script> block containing the KAT marker");
  process.exit(1);
}
const engineSrc = scripts[1].split(MARK)[0];
const E = new Function(
  engineSrc + ";return {plaqueSeal, plaqueOpen, permuteWords, wordsToBytes, toHex};"
)();

// 1. Zero-input vectors: SPEC.md "Permutation test vectors".
const spec = rd("SPEC.md");
const specVec = label => {
  const m = spec.match(new RegExp("`" + label + "` \\(\\d+ rounds\\):\\s*```text\\s*([0-9a-f]{64})\\s*([0-9a-f]{64})"));
  return m ? m[1] + m[2] : null;
};
const pageVec = name => {
  const m = html.match(new RegExp(name + " =\\s*\"([0-9a-f]{64})\" \\+\\s*\"([0-9a-f]{64})\""));
  return m ? m[1] + m[2] : null;
};
for (const [label, rounds, constName] of [["normal", 8, "SPEC_KAT_8"], ["extra_safe", 12, "SPEC_KAT_12"]]) {
  const want = specVec(label);
  check(want !== null, `SPEC.md zero-input vector for ${label} found`);
  const got = E.toHex(E.wordsToBytes(E.permuteWords(new Uint32Array(16), rounds)));
  check(got === want, `zero-input permutation, ${rounds} rounds, matches SPEC.md`);
  check(pageVec(constName) === want, `page constant ${constName} equals SPEC.md`);
}

// 2. LWC KAT files.
const hexBytes = h => Uint8Array.from((h.match(/../g) || []).map(x => parseInt(x, 16)));
let total = 0;
for (const [file, rounds] of [
  ["vectors/LWC_AEAD_KAT_256_96_v040_normal.txt", 8],
  ["vectors/LWC_AEAD_KAT_256_96_v040_extra_safe.txt", 12],
]) {
  let n = 0, seal = 0, open = 0, reject = 0;
  for (const blk of rd(file).split(/\r?\n\s*\r?\n/)) {
    const field = k => {
      const m = blk.match(new RegExp("^" + k + " = ?(.*)$", "m"));
      return m ? m[1].trim() : null;
    };
    if (field("Count") === null) continue;
    n++;
    const K = hexBytes(field("Key")), N = hexBytes(field("Nonce"));
    const P = hexBytes(field("PT")), A = hexBytes(field("AD"));
    const want = field("CT").toLowerCase();
    const r = E.plaqueSeal(K, N, A, P, rounds);
    if (E.toHex(r.ct) + E.toHex(r.tag) === want) seal++;
    const o = E.plaqueOpen(K, N, A, r.ct, r.tag, rounds);
    if (o.ok && E.toHex(o.pt) === E.toHex(P)) open++;
    const bad = new Uint8Array(r.tag);
    bad[n % 32] ^= 1 << (n % 8);
    if (!E.plaqueOpen(K, N, A, r.ct, bad, rounds).ok) reject++;
  }
  total += n;
  const base = path.basename(file);
  check(n > 0, `${base}: ${n} vectors read`);
  check(seal === n, `${base}: seal CT||tag ${seal}/${n}`);
  check(open === n, `${base}: open returns PT ${open}/${n}`);
  check(reject === n, `${base}: 1-bit tag change rejected ${reject}/${n}`);
}
console.log(`${failures === 0 ? "OK" : "FAILED"}: ${total} KAT vectors, ${failures} failed checks`);
process.exit(failures === 0 ? 0 : 1);
