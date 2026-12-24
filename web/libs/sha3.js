const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x8000000080008009n, 0x800000008000000an,
  0x800000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14]
];
const MASK64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  n = BigInt(n);
  if (n === 0n) return x & MASK64;
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(state) {
  const B = Array.from({ length: 5 }, () => new Array(5).fill(0n));
  const C = new Array(5).fill(0n);
  const D = new Array(5).fill(0n);

  for (let round = 0; round < KECCAK_ROUNDS; round++) {
    for (let x = 0; x < 5; x++) {
      C[x] = state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x][y] ^= D[x];
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        B[y][(2 * x + 3 * y) % 5] = rotl64(state[x][y], KECCAK_ROT[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]);
      }
    }
    state[0][0] ^= KECCAK_RC[round];
  }
}

class KeccakSponge {
  constructor(rateBytes, domainSep) {
    this.rate = rateBytes;
    this.domainSep = domainSep;
    this.state = Array.from({ length: 5 }, () => new Array(5).fill(0n));
    this.buf = new Uint8Array(rateBytes);
    this.pos = 0;
    this.squeezed = false;
  }

  absorbBlock(block) {
    const lanes = this.rate >> 3;
    for (let i = 0; i < lanes; i++) {
      let lane = 0n;
      const off = i << 3;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(block[off + b]) << BigInt(b << 3);
      }
      const x = i % 5;
      const y = (i / 5) | 0;
      this.state[x][y] ^= lane;
    }
    keccakF1600(this.state);
  }

  update(data) {
    let offset = 0;
    while (offset < data.length) {
      const take = Math.min(this.rate - this.pos, data.length - offset);
      this.buf.set(data.subarray(offset, offset + take), this.pos);
      this.pos += take;
      offset += take;
      if (this.pos === this.rate) {
        this.absorbBlock(this.buf);
        this.pos = 0;
      }
    }
    return this;
  }

  finalize() {
    if (this.squeezed) return;
    this.buf.fill(0, this.pos);
    this.buf[this.pos] ^= this.domainSep;
    this.buf[this.rate - 1] ^= 0x80;
    this.absorbBlock(this.buf);
    this.pos = 0;
    this.squeezed = true;
  }

  squeeze(outLen) {
    this.finalize();
    const out = new Uint8Array(outLen);
    let written = 0;
    while (written < outLen) {
      if (this.pos === this.rate) {
        keccakF1600(this.state);
        this.pos = 0;
      }
      const laneIdx = this.pos >> 3;
      const byteIdx = this.pos & 7;
      const x = laneIdx % 5;
      const y = (laneIdx / 5) | 0;
      out[written++] = Number((this.state[x][y] >> BigInt(byteIdx << 3)) & 0xffn);
      this.pos++;
    }
    return out;
  }
}

function sha3_256(data) {
  return new KeccakSponge(136, 0x06).update(data).squeeze(32);
}
function sha3_512(data) {
  return new KeccakSponge(72, 0x06).update(data).squeeze(64);
}
function shake256(data, outLen) {
  return new KeccakSponge(136, 0x1f).update(data).squeeze(outLen);
}
