// Bundles the wallet into dist/ (no CDN, no runtime dependencies): node build.mjs
import { build } from "esbuild";
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

rmSync("dist", { recursive: true, force: true });
mkdirSync("dist", { recursive: true });
await build({ entryPoints: ["src/ui/app.js"], bundle: true, minify: true, format: "iife", target: ["es2022"], outfile: "dist/app.js", legalComments: "none", sourcemap: false });
for (const f of ["index.html", "style.css", "manifest.webmanifest"]) cpSync(`src/${f}`, `dist/${f}`);
cpSync("src/assets", "dist", { recursive: true });
// the build id (service-worker cache version) covers EVERY published file except sw.js itself, so a changed icon or manifest also refreshes installed copies
const hash = createHash("sha256");
for (const f of readdirSync("dist").sort()) if (f !== "sw.js") hash.update(f).update(readFileSync(`dist/${f}`));
const buildId = hash.digest("hex").slice(0, 12);
writeFileSync("dist/sw.js", readFileSync("src/sw.js", "utf8").replace("__BUILD__", buildId));
console.log(`built dist/ (build ${buildId}, app.js ${(readFileSync("dist/app.js").length / 1024).toFixed(0)} KB)`);
