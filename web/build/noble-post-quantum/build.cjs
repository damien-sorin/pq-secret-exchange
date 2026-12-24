const fs = require('node:fs');
const path = require('node:path');
const esbuild = require('esbuild');

const hashExports = {
  '@noble/hashes/_md.js': ['_primeRoots', 'SHA256_IV'],
  '@noble/hashes/sha3.js': ['_keccakP1600BI'],
  '@noble/hashes/utils.js': [
    'abytes', 'ahash', 'anumber', 'bytesToHex', 'concatBytes',
    'isBytes', 'isLE', 'randomBytes',
  ],
};

const externalHashes = {
  name: 'external-hashes',
  setup(build) {
    build.onResolve({ filter: /^@noble\/hashes\// }, ({ path: importPath }) => {
      if (!hashExports[importPath]) throw new Error(`Unexpected hash import: ${importPath}`);
      return { path: importPath, namespace: 'external-hashes' };
    });
    build.onLoad({ filter: /.*/, namespace: 'external-hashes' }, ({ path: importPath }) => ({
      contents: `export const { ${hashExports[importPath].join(', ')} } = globalThis.NobleHashes;`,
      loader: 'js',
    }));
  },
};

async function main() {
  const result = await esbuild.build({
    absWorkingDir: __dirname,
    entryPoints: ['ml-kem-entry.js'],
    outfile: path.join(__dirname, '..', '..', 'libs', 'ext', 'noble-post-quantum.js'),
    bundle: true,
    platform: 'browser',
    format: 'iife',
    target: 'es2020',
    legalComments: 'eof',
    metafile: true,
    plugins: [externalHashes],
  });
  const unexpected = Object.keys(result.metafile.inputs)
    .map((input) => input.replace(/\\/g, '/'))
    .filter((input) => input.startsWith('node_modules/') && !input.startsWith('node_modules/@noble/post-quantum/'));
  if (unexpected.length) throw new Error(`Unexpected bundled dependencies: ${unexpected.join(', ')}`);
  fs.copyFileSync(
    path.join(__dirname, 'node_modules', '@noble', 'post-quantum', 'LICENSE'),
    path.join(__dirname, '..', '..', 'libs', 'ext', 'LICENSE.noble-post-quantum'),
  );
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
