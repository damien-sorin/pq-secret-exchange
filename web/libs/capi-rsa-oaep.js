const RSA_OAEP_BITS = Object.freeze({
  'RSA-OAEP-3072': 3072,
  'RSA-OAEP-4096': 4096,
  'RSA-OAEP-8192': 8192,
});

class RSAOAEP {
  static isAlgorithm(algorithm) {
    return Object.hasOwn(RSA_OAEP_BITS, algorithm);
  }

  static getBits(algorithm) {
    if (!this.isAlgorithm(algorithm)) throw new Error(`Unsupported RSA algorithm: ${algorithm}`);
    return RSA_OAEP_BITS[algorithm];
  }

  static getConstants(algorithm) {
    const bytes = this.getBits(algorithm) / 8;
    return { publicKeySize: bytes, ciphertextSize: bytes };
  }

  static async keygen(algorithm) {
    const bits = this.getBits(algorithm);
    const pair = await crypto.subtle.generateKey({
      name: 'RSA-OAEP', modulusLength: bits,
      publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'
    }, false, ['encrypt', 'decrypt']);
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    if (jwk.e !== 'AQAB' || typeof jwk.n !== 'string') throw new Error('Invalid RSA public key');
    const base64 = jwk.n.replace(/-/g, '+').replace(/_/g, '/');
    const publicKey = decodeBase64(base64 + '='.repeat((4 - base64.length % 4) % 4));
    if (publicKey.length !== bits / 8 || !(publicKey[0] & 0x80)) throw new Error('Invalid RSA public key length');
    return { publicKey, secretKey: pair.privateKey, algorithm };
  }

  static async encrypt(publicKey, secret, algorithm) {
    const { publicKeySize } = this.getConstants(algorithm);
    if (!ArrayBuffer.isView(publicKey) || Object.prototype.toString.call(publicKey) !== '[object Uint8Array]' ||
        publicKey.length !== publicKeySize ||
        !(publicKey[0] & 0x80)) throw new Error('Invalid RSA public key length');
    const n = encodeBase64(publicKey).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n, e: 'AQAB' },
      { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, secret));
  }

  static async decrypt(secretKey, ciphertext, algorithm) {
    if (ciphertext.length !== this.getConstants(algorithm).ciphertextSize) {
      throw new Error('Invalid RSA ciphertext length');
    }
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, secretKey, ciphertext));
  }
}
