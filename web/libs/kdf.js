const KeyDerivation = {
  maxBytes(algorithm) {
    if (algorithm === 'HKDF-SHA-512' || algorithm === 'HKDF-SHA3-512') return HKDF.maxBytes(algorithm);
    if (algorithm === 'BLAKE3') return null;
    throw new Error(`Unsupported key derivation: ${algorithm}`);
  },

  extract(algorithm, ikm, salt) {
    if (algorithm === 'HKDF-SHA-512' || algorithm === 'HKDF-SHA3-512') return HKDF.extract(algorithm, ikm, salt);
    if (algorithm === 'BLAKE3') return BLAKE3KDF.extract(ikm, salt);
    throw new Error(`Unsupported key derivation: ${algorithm}`);
  },

  expand(algorithm, key, label, length) {
    const info = new TextEncoder().encode(label);
    if (algorithm === 'HKDF-SHA-512' || algorithm === 'HKDF-SHA3-512') return HKDF.expand(algorithm, key, info, length);
    if (algorithm === 'BLAKE3') return BLAKE3KDF.expand(key, info, length);
    throw new Error(`Unsupported key derivation: ${algorithm}`);
  }
};

Object.freeze(KeyDerivation);
