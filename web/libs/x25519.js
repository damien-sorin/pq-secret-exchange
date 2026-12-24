const P25519 = (1n << 255n) - 19n;

function modP(a) {
  const r = a % P25519;
  return r >= 0n ? r : r + P25519;
}

function invP(a) {
  let base = modP(a);
  let exp = P25519 - 2n;
  let res = 1n;
  while (exp > 0n) {
    if (exp & 1n) res = (res * base) % P25519;
    base = (base * base) % P25519;
    exp >>= 1n;
  }
  return res;
}

function decodeLittleEndian25519(bytes) {
  let n = 0n;
  for (let i = 0; i < 32; i++) {
    n |= BigInt(bytes[i]) << BigInt(i * 8);
  }
  return n;
}

function encodeLittleEndian25519(n) {
  const out = new Uint8Array(32);
  let v = modP(n);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function clampScalar25519(kBytes) {
  const k = new Uint8Array(kBytes);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return decodeLittleEndian25519(k);
}

function x25519ScalarMult(kBytes, uBytes) {
  const k = clampScalar25519(kBytes);
  const uMasked = new Uint8Array(uBytes);
  uMasked[31] &= 127;
  const x_1 = decodeLittleEndian25519(uMasked) % P25519;

  let x_2 = 1n;
  let z_2 = 0n;
  let x_3 = x_1;
  let z_3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t--) {
    const k_t = (k >> BigInt(t)) & 1n;
    swap ^= k_t;
    if (swap === 1n) {
      [x_2, x_3] = [x_3, x_2];
      [z_2, z_3] = [z_3, z_2];
    }
    swap = k_t;

    const A = modP(x_2 + z_2);
    const AA = modP(A * A);
    const B = modP(x_2 - z_2);
    const BB = modP(B * B);
    const E = modP(AA - BB);
    const C = modP(x_3 + z_3);
    const D = modP(x_3 - z_3);
    const DA = modP(D * A);
    const CB = modP(C * B);
    const daPlusCb = modP(DA + CB);
    const daMinusCb = modP(DA - CB);

    x_3 = modP(daPlusCb * daPlusCb);
    z_3 = modP(x_1 * modP(daMinusCb * daMinusCb));
    x_2 = modP(AA * BB);
    z_2 = modP(E * modP(AA + modP(121665n * E)));
  }

  if (swap === 1n) {
    [x_2, x_3] = [x_3, x_2];
    [z_2, z_3] = [z_3, z_2];
  }

  const res = modP(x_2 * invP(z_2));
  return encodeLittleEndian25519(res);
}

const X25519_BASEPOINT = new Uint8Array(32);
X25519_BASEPOINT[0] = 9;

const x25519 = {
  getPublicKey(sk) {
    return x25519ScalarMult(sk, X25519_BASEPOINT);
  },
  getSharedSecret(sk, pk) {
    if (pk.length !== 32) throw new Error("X25519 Public Key muss 32 Bytes lang sein.");
    const ss = x25519ScalarMult(sk, pk);
    let zero = 0;
    for (let i = 0; i < 32; i++) zero |= ss[i];
    if (zero === 0) throw new Error("Ungültiger X25519 Punkt.");
    return ss;
  }
};

/**
 * Elliptic Curve Diffie-Hellman (X25519)
 * Standards: RFC 7748, provides 128-bit classical security
 */
class ClassicalECDH {
  /**
   * Generate X25519 keypair
   * @param {EntropyPool} entropyPool - Entropy pool for randomness
   * @returns {Object} { publicKey, secretKey }
   */
  static keygen(entropyPool) {
    const secretKey = generateSeed("x25519-sk", 32, entropyPool);
    const publicKey = x25519.getPublicKey(secretKey);
    
    return {
      publicKey: publicKey,
      secretKey: secretKey,
      algorithm: "X25519"
    };
  }

  /**
   * Compute shared secret via ECDH
   * @param {Uint8Array} secretKey - Our secret key
   * @param {Uint8Array} publicKey - Peer's public key
   * @returns {Object} { sharedSecret }
   */
  static computeSharedSecret(secretKey, publicKey) {
    const sharedSecret = x25519.getSharedSecret(secretKey, publicKey);
    
    return {
      sharedSecret: sharedSecret,
      algorithm: "X25519"
    };
  }

  /**
   * Get constants for this scheme
   * @returns {Object}
   */
  static getConstants() {
    return {
      publicKeySize: 32,
      secretKeySize: 32,
      sharedSecretSize: 32,
      securityBits: 128
    };
  }
}
