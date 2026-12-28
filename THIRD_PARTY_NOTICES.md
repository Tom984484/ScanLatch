# Third-party notices

ScanLatch's built-in scanner page vendors **QR Code generator library** by
Project Nayuki (MIT License), embedded into `edge/src/ui.js` so the page makes
zero external requests.

- Source: https://www.nayuki.io/page/qr-code-generator-library
- Copyright (c) Project Nayuki
- License: MIT (the full notice is retained at the top of the embedded code).

The offline Worker.js merger page (`tools/scanlatch-worker-merger.html`) inlines
**acorn**, a tiny JavaScript parser, vendored at `tools/vendor/acorn.cjs`
(v8.15.0, unmodified UMD build) so the page parses code locally with zero
external requests.

- Source: https://github.com/acornjs/acorn (npm `acorn@8.15.0`)
- Copyright (C) 2012-2022 by various contributors (see AUTHORS)
- License: MIT (full text in `tools/vendor/acorn.LICENSE`).
