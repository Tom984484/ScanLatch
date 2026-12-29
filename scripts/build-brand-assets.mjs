#!/usr/bin/env node
/**
 * Brand asset pipeline for ScanLatch.
 *
 * Reads the square-corrected `assets/logo.svg` and deterministically emits:
 *   - edge/src/brand.js                       (inline mark SVG + canvas path list)
 *   - android/.../drawable/ic_launcher_foreground.xml  (108dp adaptive foreground)
 *   - android/.../drawable/ic_launcher_monochrome.xml  (themed icon, API 33+)
 *   - android/.../drawable/ic_brand_mark.xml           (in-app brand mark)
 *
 * The icon mark = scan brackets + shield + padlock from the logo (the wordmark
 * is intentionally excluded so the mark stays legible at 24–48dp). Its square
 * crop is derived from the sampled Bézier bounds of those paths.
 *
 * Zero external dependencies. Re-run after editing assets/logo.svg:
 *     node scripts/build-brand-assets.mjs
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const LOGO = resolve(ROOT, "assets/logo.svg");

const BRAND = {
  primary: "#0157F7",
  primaryDeep: "#0B3FC4",
  cyan: "#00BEFE",
  cyanOnWhite: "#0198FC",
  navy: "#021737",
  ink: "#021839",
};

/** class → flat colours for (page CSS variable / QR-plate canvas / Android vector). */
const MARK_CLASSES = {
  // Android launcher icon sits on the light #F4F8FF background: use the deeper
  // brand cyan (#0179FC, ≥ 3.8:1 on #F4F8FF) so brackets stay crisp.
  "bracket-top-left": { cls: "sl-c1", canvas: "#0198FC", android: "#0179FC" },
  "bracket-top-right": { cls: "sl-c2", canvas: "#0157F7", android: "#0157F7" },
  "bracket-bottom-left": { cls: "sl-c2", canvas: "#0157F7", android: "#0157F7" },
  "bracket-bottom-right": { cls: "sl-c1", canvas: "#0198FC", android: "#0179FC" },
  "shield-upper-left": { cls: "sl-s1", canvas: "#0B3FC4", android: "#3F8CFF" },
  "shield-upper-right": { cls: "sl-s2", canvas: "#0157F7", android: "#2F7BFF" },
  "shield-lower-left": { cls: "sl-s1", canvas: "#0B3FC4", android: "#3F8CFF" },
  "shield-lower-right": { cls: "sl-s2", canvas: "#0157F7", android: "#2F7BFF" },
  padlock: { cls: "sl-lock", canvas: "#FFFFFF", android: "#FFFFFF" },
};
/** Paths that are NOT part of the compact mark (wordmark + orbital swoosh). */
const SKIP_IDS = new Set(["orbital-swoosh"]);

/* ------------------------------ SVG parsing ------------------------------- */

function bboxOfPath(d) {
  const tokens = d.match(/[MLCZ]|-?\d+(?:\.\d+)?/g) || [];
  let i = 0;
  let cmd = null;
  let cx = 0, cy = 0, sx = 0, sy = 0;
  let minx = Infinity, miny = Infinity, maxx = -Infinity, maxy = -Infinity;
  const add = (x, y) => {
    if (x < minx) minx = x;
    if (x > maxx) maxx = x;
    if (y < miny) miny = y;
    if (y > maxy) maxy = y;
  };
  const num = () => Number(tokens[i++]);
  while (i < tokens.length) {
    if (/[MLCZ]/.test(tokens[i])) cmd = tokens[i++];
    if (cmd === "M") {
      cx = num(); cy = num(); sx = cx; sy = cy; add(cx, cy);
      cmd = "L";
    } else if (cmd === "L") {
      cx = num(); cy = num(); add(cx, cy);
    } else if (cmd === "C") {
      const x1 = num(), y1 = num(), x2 = num(), y2 = num(), x3 = num(), y3 = num();
      for (let t = 0; t <= 1; t += 1 / 64) {
        const u = 1 - t;
        add(
          u * u * u * cx + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3,
          u * u * u * cy + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3,
        );
      }
      cx = x3; cy = y3;
    } else if (cmd === "Z") {
      cx = sx; cy = sy;
    } else {
      throw new Error(`unsupported path command ${cmd}`);
    }
  }
  return { minx, miny, maxx, maxy };
}

function parseMarkPaths(svg) {
  const start = svg.indexOf('<g id="scan-frame">');
  const end = svg.indexOf('<g id="wordmark-cn">');
  if (start < 0 || end < 0) throw new Error("assets/logo.svg: expected scan-frame and wordmark-cn groups");
  const iconGroup = svg.slice(start, end);
  const paths = [];
  for (const match of iconGroup.matchAll(/<path\b([^>]*?)\/>/g)) {
    const attrs = match[1];
    const id = /id="([^"]+)"/.exec(attrs)?.[1];
    const d = /\sd="([^"]+)"/.exec(attrs)?.[1];
    if (!id || !d) continue;
    if (SKIP_IDS.has(id)) continue;
    const meta = MARK_CLASSES[id];
    if (!meta) throw new Error(`no brand class mapping for path id ${id}`);
    paths.push({
      id,
      d,
      cls: meta.cls,
      canvas: meta.canvas,
      android: meta.android,
      evenOdd: /fill-rule="evenodd"/.test(attrs),
    });
  }
  if (paths.length !== Object.keys(MARK_CLASSES).length) {
    throw new Error(`expected ${Object.keys(MARK_CLASSES).length} mark paths, got ${paths.length}`);
  }
  return paths;
}

function round(value, digits = 2) {
  return Number(value.toFixed(digits));
}

/* --------------------------------- build ---------------------------------- */

const svg = readFileSync(LOGO, "utf8");
const MARK = parseMarkPaths(svg);

let b = { minx: Infinity, miny: Infinity, maxx: -Infinity, maxy: -Infinity };
for (const path of MARK) {
  const p = bboxOfPath(path.d);
  b = {
    minx: Math.min(b.minx, p.minx), miny: Math.min(b.miny, p.miny),
    maxx: Math.max(b.maxx, p.maxx), maxy: Math.max(b.maxy, p.maxy),
  };
}
const width = b.maxx - b.minx;
const height = b.maxy - b.miny;
const size = Math.max(width, height);
const crop = {
  x: round(b.minx, 2),
  y: round(b.miny - (size - height) / 2, 2),
  size: round(size, 2),
};

/* ------------------------------ edge/src/brand.js -------------------------- */

const markSvgPaths = MARK.map((p) => `<path class="${p.cls}" d="${p.d}"/>`).join("");
const MARK_SVG = `<svg class="brandlogo" viewBox="${crop.x} ${crop.y} ${crop.size} ${crop.size}" role="img" aria-label="ScanLatch">${markSvgPaths}</svg>`;

// Favicon: fully self-contained — its own xmlns/viewBox and literal brand hex
// fills (the page's .sl-* classes / CSS variables do not exist inside a browser
// tab icon). Uses the white-plate palette so the blue/cyan shield and white
// padlock stay legible on both light and dark tab bars.
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${crop.x} ${crop.y} ${crop.size} ${crop.size}">${MARK.map((p) => `<path fill="${p.canvas}"${p.evenOdd ? ' fill-rule="evenodd"' : ""} d="${p.d}"/>`).join("")}</svg>`;

const MARK_PATHS = MARK.map((p) => ({
  cls: p.cls,
  fill: p.canvas,
  evenOdd: p.evenOdd,
  d: p.d,
}));

const brandJs = `/**
 * ScanLatch brand assets — GENERATED FILE, do not edit by hand.
 *
 * Source: assets/logo.svg (square-corrected from "Scanlatch Logo.svg").
 * Regenerate: node scripts/build-brand-assets.mjs
 */

/** Brand palette extracted from the logo gradients / wordmark. */
export const BRAND_COLORS = Object.freeze(${JSON.stringify(BRAND, null, 2)});

/** Square crop of the icon mark (scan brackets + shield + padlock) inside assets/logo.svg. */
export const MARK_VIEWBOX = Object.freeze(${JSON.stringify(crop)});

/**
 * Flat-fill path list for <canvas> drawing (QR centre plate is always white,
 * so these fills are light-theme safe by construction).
 */
export const MARK_PATHS = Object.freeze(${JSON.stringify(MARK_PATHS, null, 2)}.map(Object.freeze));

/** Inline SVG mark (colours come from the page CSS variables via the sl-* classes). */
export const MARK_SVG = ${JSON.stringify(MARK_SVG)};

/** Fully self-contained favicon SVG: own xmlns + square viewBox + literal brand hex fills. */
export const FAVICON_SVG = ${JSON.stringify(FAVICON_SVG)};

/** data: URI for <link rel="icon"> — equal to "data:image/svg+xml," + encodeURIComponent(FAVICON_SVG). */
export const FAVICON_DATA_URI = "data:image/svg+xml," + encodeURIComponent(FAVICON_SVG);
`;

const BRAND_JS = resolve(ROOT, "edge/src/brand.js");
writeFileSync(BRAND_JS, brandJs, "utf8");

/* --------------------------- Android VectorDrawables ---------------------- */

function vectorXml({ width, height, scale, translateX, translateY, paths, comment }) {
  const group = [
    `    <group`,
    `        android:translateX="${translateX}"`,
    `        android:translateY="${translateY}"`,
    `        android:scaleX="${scale}"`,
    `        android:scaleY="${scale}">`,
    ...paths.map((p) => {
      const fill = p.evenOdd
        ? `        <path\n            android:fillColor="${p.fill}"\n            android:fillType="evenOdd"\n            android:pathData="${p.d}" />`
        : `        <path\n            android:fillColor="${p.fill}"\n            android:pathData="${p.d}" />`;
      return fill;
    }),
    `    </group>`,
  ].join("\n");
  return `<?xml version="1.0" encoding="utf-8"?>
<!-- ${comment} -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="${width}dp"
    android:height="${height}dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
${group}
</vector>
`;
}

// Adaptive icon: keep the whole mark inside the 66dp-diameter safe circle (radius 33dp;
// use 31dp so the corners never touch the mask edge).
const halfDiag = Math.sqrt((width / 2) ** 2 + (height / 2) ** 2);
const fgScale = round(31 / halfDiag, 5);
const fgTx = round(54 - (b.minx + width / 2) * fgScale, 2);
const fgTy = round(54 - (b.miny + height / 2) * fgScale, 2);

const launcherForeground = vectorXml({
  width: 108,
  height: 108,
  scale: fgScale,
  translateX: fgTx,
  translateY: fgTy,
  paths: MARK.map((p) => ({ d: p.d, fill: p.android, evenOdd: p.evenOdd })),
  comment: "GENERATED by scripts/build-brand-assets.mjs from assets/logo.svg — adaptive icon foreground (108dp, mark inside the 66dp safe circle).",
});

// Monochrome (themed icon): brackets + padlock only; the shield is dropped so the
// lock stays visible after the system tints every opaque pixel.
const monochromePaths = MARK
  .filter((p) => p.id.startsWith("bracket-") || p.id === "padlock")
  .map((p) => ({ d: p.d, fill: "#FFFFFF", evenOdd: p.evenOdd }));
const launcherMonochrome = vectorXml({
  width: 108,
  height: 108,
  scale: fgScale,
  translateX: fgTx,
  translateY: fgTy,
  paths: monochromePaths,
  comment: "GENERATED by scripts/build-brand-assets.mjs from assets/logo.svg — monochrome themed icon (brackets + padlock).",
});

// In-app brand mark: fills most of the 108 viewport (no mask safe zone needed).
const markScale = round(96 / size, 5);
const markTx = round(54 - (b.minx + width / 2) * markScale, 2);
const markTy = round(54 - (b.miny + height / 2) * markScale, 2);
const brandMark = vectorXml({
  width: 28,
  height: 28,
  scale: markScale,
  translateX: markTx,
  translateY: markTy,
  paths: MARK.map((p) => ({ d: p.d, fill: p.android, evenOdd: p.evenOdd })),
  comment: "GENERATED by scripts/build-brand-assets.mjs from assets/logo.svg — in-app brand mark (28dp).",
});

const RES_DRAWABLE = resolve(ROOT, "android/src/main/res/drawable");
mkdirSync(RES_DRAWABLE, { recursive: true });
writeFileSync(resolve(RES_DRAWABLE, "ic_launcher_foreground.xml"), launcherForeground, "utf8");
writeFileSync(resolve(RES_DRAWABLE, "ic_launcher_monochrome.xml"), launcherMonochrome, "utf8");
writeFileSync(resolve(RES_DRAWABLE, "ic_brand_mark.xml"), brandMark, "utf8");

/* --------------------------------- report --------------------------------- */

console.log(`brand mark: ${MARK.length} paths, crop ${crop.x} ${crop.y} ${crop.size} ${crop.size}`);
console.log(`wrote ${relative(ROOT, BRAND_JS).split("\\").join("/")} (${MARK_SVG.length} B inline svg, ${FAVICON_SVG.length} B favicon svg)`);
console.log(`wrote android/src/main/res/drawable/{ic_launcher_foreground,ic_launcher_monochrome,ic_brand_mark}.xml`);
console.log(`  launcher: scale=${fgScale} translate=(${fgTx}, ${fgTy})`);
console.log(`  brand:    scale=${markScale} translate=(${markTx}, ${markTy})`);
