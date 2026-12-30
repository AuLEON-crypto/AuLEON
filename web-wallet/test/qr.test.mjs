import { test } from "node:test";
import assert from "node:assert/strict";
import qrcode from "qrcode-generator";
import jsQR from "jsqr";
import { buildPaymentUri, parsePaymentUri } from "../src/core/uri.js";

import { readFileSync } from "node:fs";
const ADDR = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url))).keys[0].addr;

// Same module layout as ui/qr.js (quiet zone of 2 modules), rasterised without a canvas.
function raster(text, cell = 6, quiet = 2) {
  const q = qrcode(0, "M"); q.addData(text); q.make();
  const n = q.getModuleCount(), size = (n + quiet * 2) * cell, px = new Uint8ClampedArray(size * size * 4).fill(255);
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c))
    for (let y = 0; y < cell; y++) for (let x = 0; x < cell; x++) { const i = (((r + quiet) * cell + y) * size + (c + quiet) * cell + x) * 4; px[i] = px[i + 1] = px[i + 2] = 0; }
  return { px, size };
}

test("QR codes of addresses and payment links decode back (what the camera scanner reads)", () => {
  for (const text of [ADDR, buildPaymentUri(ADDR, "1.5"), buildPaymentUri(ADDR, "0.00000001")]) {
    const { px, size } = raster(text);
    const got = jsQR(px, size, size);
    assert.ok(got, text);
    assert.equal(got.data, text);
    assert.ok(parsePaymentUri(got.data));
  }
});
