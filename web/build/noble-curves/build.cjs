const fs = require('node:fs');
const path = require('node:path');
const esbuild = require('esbuild');

const result = esbuild.buildSync({
  absWorkingDir: __dirname,
  entryPoints: ['curves-entry.js'],
  outfile: path.join(__dirname, '..', '..', 'libs', 'ext', 'noble-curves.js'),
  bundle: true,
  platform: 'browser',
  format: 'iife',
  target: 'es2020',
  legalComments: 'eof',
  metafile: true,
});
const unexpected = Object.keys(result.metafile.inputs)
  .map((input) => input.replace(/\\/g, '/'))
  .filter((input) => input.startsWith('node_modules/') &&
    !input.startsWith('node_modules/@noble/curves/') &&
    !input.startsWith('node_modules/@noble/hashes/'));
if (unexpected.length) throw new Error(`Unexpected bundled dependencies: ${unexpected.join(', ')}`);
fs.copyFileSync(
  path.join(__dirname, 'node_modules', '@noble', 'curves', 'LICENSE'),
  path.join(__dirname, '..', '..', 'libs', 'ext', 'LICENSE.noble-curves'),
);
