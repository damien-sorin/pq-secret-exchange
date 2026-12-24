import { _primeRoots, SHA256_IV } from '@noble/hashes/_md.js';
import { _keccakP1600BI } from '@noble/hashes/sha3.js';
import {
  abytes, ahash, anumber, bytesToHex, concatBytes,
  isBytes, isLE, randomBytes,
} from '@noble/hashes/utils.js';

globalThis.NobleHashes = {
  _primeRoots, SHA256_IV, _keccakP1600BI,
  abytes, ahash, anumber, bytesToHex, concatBytes,
  isBytes, isLE, randomBytes,
};
