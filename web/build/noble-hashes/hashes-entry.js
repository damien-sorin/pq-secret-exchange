import { _primeRoots, SHA256_IV } from '@noble/hashes/_md.js';
import { _keccakP1600BI, sha3_256, sha3_512, shake256 } from '@noble/hashes/sha3.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { extract, expand } from '@noble/hashes/hkdf.js';
import { blake3 } from '@noble/hashes/blake3.js';
import {
  abytes, ahash, anumber, bytesToHex, concatBytes,
  isBytes, isLE, randomBytes,
} from '@noble/hashes/utils.js';

globalThis.NobleHashes = {
  _primeRoots, SHA256_IV, _keccakP1600BI,
  abytes, ahash, anumber, bytesToHex, concatBytes,
  isBytes, isLE, randomBytes,
  sha3_256, sha3_512, shake256, sha512, extract, expand, blake3,
};
