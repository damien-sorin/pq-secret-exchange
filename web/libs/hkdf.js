const HKDF_SHA512 = {
  extract(ikm, salt) {
    return NobleHashes.extract(NobleHashes.sha512, ikm, salt);
  },

  expand(prk, info, length) {
    return NobleHashes.expand(NobleHashes.sha512, prk, info, length);
  }
};

Object.freeze(HKDF_SHA512);
