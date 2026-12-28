// Cloudflare Pages Functions middleware example.
// Place this file at <pages-project>/functions/_middleware.js and copy
// edge/src/ next to it (or adjust the relative import).
import { onRequest as scanlatch } from "../../../src/index.js";

export const onRequest = (context) => scanlatch(context);
