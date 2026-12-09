#!/usr/bin/env node
/**
 * Syncs canonical `relay-shared/core.js` into self-contained `_core.js` copies inside
 * `relay-cloudflare/src/_core.js` and `relay-vercel/api/_core.js` so Vercel's root-scoped
 * deploy and Cloudflare's wrangler bundle never escape their working directory.
 *
 * Usage:
 *   node scripts/sync-relay-core.mjs         # write synced files
 *   node scripts/sync-relay-core.mjs --check # exit 1 if any target drifted
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const sourcePath = path.join(rootDir, 'relay-shared', 'core.js');
const targets = [
  path.join(rootDir, 'relay-cloudflare', 'src', '_core.js'),
  path.join(rootDir, 'relay-vercel', 'api', '_core.js'),
];

const checkOnly = process.argv.includes('--check');
const rawSource = fs.readFileSync(sourcePath, 'utf8').replace(/\r\n/g, '\n');
const generated = `// AUTO-GENERATED from relay-shared/core.js via scripts/sync-relay-core.mjs — DO NOT EDIT DIRECTLY.\n${rawSource}`;

let drifted = false;
for (const target of targets) {
  const existing = fs.existsSync(target) ? fs.readFileSync(target, 'utf8').replace(/\r\n/g, '\n') : null;
  if (existing !== generated) {
    if (checkOnly) {
      console.error(`[DRIFT] ${path.relative(rootDir, target)} differs from relay-shared/core.js`);
      drifted = true;
    } else {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, generated, 'utf8');
      console.log(`[SYNCED] ${path.relative(rootDir, target)}`);
    }
  } else if (checkOnly) {
    console.log(`[OK] ${path.relative(rootDir, target)}`);
  }
}

if (checkOnly && drifted) {
  console.error('Run `node scripts/sync-relay-core.mjs` to resync relay cores.');
  process.exit(1);
}
