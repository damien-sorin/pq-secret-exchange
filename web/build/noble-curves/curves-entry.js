import { x25519 } from '@noble/curves/ed25519.js';
import { x448 } from '@noble/curves/ed448.js';
import { p384, p521 } from '@noble/curves/nist.js';

globalThis.NobleCurves = { x25519, x448, p384, p521 };
