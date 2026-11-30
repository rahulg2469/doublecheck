// DoubleCheck - dashboard site Lambda (GET /)
// CloudFront is blocked in Learner Lab, so the dashboard page is served over
// HTTPS by this Lambda behind the same HTTP API as the webhook and the
// dashboard API. The page is bundled with the function and calls /api/* itself.

import { readFileSync } from "node:fs";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");

export const handler = async () => ({
  statusCode: 200,
  headers: {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=31536000",
  },
  body: html,
});
