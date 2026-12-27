const SAS_MATERIAL_BYTES = 32;

function sampleSharedSecret(algorithm, key, alphabet, length) {
  if (typeof alphabet !== 'string' || alphabet.length < 2 ||
      new Set(alphabet).size !== alphabet.length ||
      !Number.isSafeInteger(length) || length < 1) {
    throw new Error('Invalid output alphabet or length');
  }
  const base = BigInt(alphabet.length);
  const range = base ** BigInt(length);
  const bits = (range - 1n).toString(2).length;
  const byteLength = Math.ceil(bits / 8);
  const maximum = KeyDerivation.maxBytes(algorithm);
  if (maximum !== null && byteLength > maximum) throw new Error('KDF output limit exceeded');
  for (let counter = 0; counter < 128; counter++) {
    const bytes = KeyDerivation.expand(algorithm, key,
      `PQ-Secret-Exchange v2 output ${counter}`, byteLength);
    try {
      bytes[0] &= 255 >>> (byteLength * 8 - bits);
      let value = BigInt(`0x${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`);
      if (value >= range) continue;
      const chars = new Array(length);
      for (let i = length - 1; i >= 0; i--) {
        chars[i] = alphabet[Number(value % base)];
        value /= base;
      }
      return chars.join('');
    } finally {
      bytes.fill(0);
    }
  }
  const error = new Error('Unable to generate uniformly distributed output after 128 attempts');
  error.code = 'OUTPUT_SAMPLING_EXHAUSTED';
  throw error;
}

async function deriveHybridSecrets(params) {
  const {
    pqSharedSecretA, pqSharedSecretB, classicalSharedSecret,
    publicBundleA, publicBundleB, ciphertextA, ciphertextB,
    classical, pq, kdf, alphabet, length
  } = params;
  const classicalConstants = ClassicalKeyExchange.getConstants(classical);
  const classicalLength = classicalConstants.sharedSecretSize;
  const pqConstants = PostQuantumKEM.getConstants(pq);
  const bundleLength = 36 + pqConstants.publicKeySize + classicalConstants.publicKeySize + 32;
  for (const [value, expected] of [
    [pqSharedSecretA, 32], [pqSharedSecretB, 32], [classicalSharedSecret, classicalLength],
    [publicBundleA, bundleLength], [publicBundleB, bundleLength],
    [ciphertextA, pqConstants.ciphertextSize + classicalConstants.ciphertextSize],
    [ciphertextB, pqConstants.ciphertextSize + classicalConstants.ciphertextSize]
  ]) {
    if (!ArrayBuffer.isView(value) || Object.prototype.toString.call(value) !== '[object Uint8Array]' ||
        value.length !== expected) {
      throw new Error('Invalid hybrid derivation input length');
    }
  }
  const encoder = new TextEncoder();
  const transcript = concatBytes(
    encoder.encode('PQ-Secret-Exchange-v2'),
    publicBundleA, publicBundleB, ciphertextA, ciphertextB
  );
  const ikm = concatBytes(pqSharedSecretA, pqSharedSecretB, classicalSharedSecret);
  let key;
  try {
    key = KeyDerivation.extract(kdf, ikm, sha3_512(transcript));
    return {
      secret: sampleSharedSecret(kdf, key, alphabet, length),
      sasMaterial: KeyDerivation.expand(kdf, key, 'PQ-Secret-Exchange v2 sas', SAS_MATERIAL_BYTES)
    };
  } finally {
    ikm.fill(0);
    if (key) key.fill(0);
  }
}
