const fs = require('node:fs');
const path = require('node:path');
const esbuild = require('esbuild');

const result = esbuild.buildSync({
  absWorkingDir: __dirname,
  entryPoints: ['hashes-entry.js'],
  outfile: path.join(__dirname, '..', '..', 'libs', 'ext', 'noble-hashes.js'),
  bundle: true,
  platform: 'browser',
  format: 'iife',
  target: 'es2020',
  legalComments: 'eof',
  metafile: true,
});
const unexpected = Object.keys(result.metafile.inputs)
  .map((input) => input.replace(/\\/g, '/'))
  .filter((input) => input.startsWith('node_modules/') && !input.startsWith('node_modules/@noble/hashes/'));
if (unexpected.length) throw new Error(`Unexpected bundled dependencies: ${unexpected.join(', ')}`);
fs.copyFileSync(
  path.join(__dirname, 'node_modules', '@noble', 'hashes', 'LICENSE'),
  path.join(__dirname, '..', '..', 'libs', 'ext', 'LICENSE.noble-hashes'),
);
