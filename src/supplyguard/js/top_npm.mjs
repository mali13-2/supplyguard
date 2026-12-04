// Save the npm "high-impact" (most popular) package names as JSON.
// Usage: node src/supplyguard/js/top_npm.mjs data/top_packages/top-npm-packages.json
// (Writes the file directly, so PowerShell's output encoding cannot corrupt it.)
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { npmHighImpact } from "npm-high-impact";

const out = process.argv[2] || "data/top_packages/top-npm-packages.json";
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({ source: "npm-high-impact", rows: npmHighImpact.map((project) => ({ project })) }));
console.log(`saved ${npmHighImpact.length} package names -> ${out}`);
