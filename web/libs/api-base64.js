function base64EncodeBytes(bytes) {
  const binary = String.fromCharCode(...bytes);
  return btoa(binary);
}

function base64DecodeBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
