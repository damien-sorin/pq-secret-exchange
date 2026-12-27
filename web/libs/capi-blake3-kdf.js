const BLAKE3KDF = {
  extract(ikm, salt) {
    const material = concatBytes(salt, ikm);
    try {
      return NobleHashes.blake3(material, {
        context: new TextEncoder().encode('PQ-Secret-Exchange v2 root key')
      });
    } finally {
      material.fill(0);
    }
  },

  expand(key, info, length) {
    const output = new Uint8Array(length);
    const state = NobleHashes.blake3.create({ context: info });
    try {
      state.update(key).xofInto(output);
      return output;
    } catch (error) {
      output.fill(0);
      throw error;
    } finally {
      state.destroy();
    }
  }
};

Object.freeze(BLAKE3KDF);
