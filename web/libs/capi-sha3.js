function sha3_256(data) {
  return NobleHashes.sha3_256(data);
}

function getSha3_512() {
  return NobleHashes.sha3_512;
}

function sha3_512(data) {
  return getSha3_512()(data);
}

function shake256(data, outLen) {
  return NobleHashes.shake256(data, { dkLen: outLen });
}
