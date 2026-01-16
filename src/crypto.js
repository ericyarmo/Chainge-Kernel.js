// Cryptographic utilities for Chainge Kernel

import * as ed from '@noble/ed25519';
import { createHash, randomBytes } from 'crypto';
import {
  CID_VERSION,
  DAG_CBOR_CODEC,
  SHA256_CODE,
  SHA256_LEN,
} from './constants.js';

// Hex encoding
export function toHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// Hex decoding
export function fromHex(hex) {
  if (hex.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

// SHA-256 hash
export function sha256(data) {
  const hash = createHash('sha256');
  hash.update(data);
  return new Uint8Array(hash.digest());
}

// Base32 encoding (RFC 4648, lowercase, no padding)
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export function base32Encode(bytes) {
  let result = '';
  let bits = 0;
  let value = 0;

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;

    while (bits >= 5) {
      bits -= 5;
      result += BASE32_ALPHABET[(value >> bits) & 0x1f];
    }
  }

  if (bits > 0) {
    result += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }

  return result;
}

// Generate CIDv1 from receipt bytes
export function generateCid(receiptBytes, receiptHash) {
  // CIDv1 = 'b' + base32lower(version || codec || hash_type || hash_len || hash)
  const cidBytes = new Uint8Array(4 + 32);
  cidBytes[0] = CID_VERSION;    // CIDv1
  cidBytes[1] = DAG_CBOR_CODEC; // dag-cbor
  cidBytes[2] = SHA256_CODE;    // sha2-256
  cidBytes[3] = SHA256_LEN;     // 32 bytes
  cidBytes.set(receiptHash, 4);

  return 'b' + base32Encode(cidBytes);
}

// ReceiptId wrapper
export class ReceiptId {
  constructor(bytes) {
    if (bytes.length !== 32) {
      throw new Error('ReceiptId must be 32 bytes');
    }
    this._bytes = bytes;
  }

  static fromBytes(bytes) {
    return new ReceiptId(new Uint8Array(bytes));
  }

  static fromHex(hex) {
    return new ReceiptId(fromHex(hex));
  }

  get hex() {
    return toHex(this._bytes);
  }

  toBytes() {
    return new Uint8Array(this._bytes);
  }

  get isZero() {
    return this._bytes.every(b => b === 0);
  }

  equals(other) {
    if (!(other instanceof ReceiptId)) return false;
    return this._bytes.every((b, i) => b === other._bytes[i]);
  }
}

// Author wrapper (Ed25519 public key)
export class Author {
  constructor(bytes) {
    if (bytes.length !== 32) {
      throw new Error('Author must be 32 bytes');
    }
    this._bytes = bytes;
  }

  static fromBytes(bytes) {
    return new Author(new Uint8Array(bytes));
  }

  static fromHex(hex) {
    return new Author(fromHex(hex));
  }

  get hex() {
    return toHex(this._bytes);
  }

  toBytes() {
    return new Uint8Array(this._bytes);
  }

  async verify(message, signature) {
    return await ed.verifyAsync(signature.toBytes(), message, this._bytes);
  }

  equals(other) {
    if (!(other instanceof Author)) return false;
    return this._bytes.every((b, i) => b === other._bytes[i]);
  }
}

// Signature wrapper
export class Signature {
  constructor(bytes) {
    if (bytes.length !== 64) {
      throw new Error('Signature must be 64 bytes');
    }
    this._bytes = bytes;
  }

  static fromBytes(bytes) {
    return new Signature(new Uint8Array(bytes));
  }

  static fromHex(hex) {
    return new Signature(fromHex(hex));
  }

  get hex() {
    return toHex(this._bytes);
  }

  toBytes() {
    return new Uint8Array(this._bytes);
  }
}

// Keypair for signing
export class Keypair {
  constructor(privateKey, publicKey) {
    this._privateKey = privateKey;
    this._publicKey = publicKey;
  }

  static async generate() {
    const seed = randomBytes(32);
    return await Keypair.fromSeed(new Uint8Array(seed));
  }

  static async fromSeed(seed) {
    if (seed.length !== 32) {
      throw new Error('Seed must be 32 bytes');
    }
    const publicKey = await ed.getPublicKeyAsync(seed);
    return new Keypair(new Uint8Array(seed), new Uint8Array(publicKey));
  }

  get author() {
    return new Author(this._publicKey);
  }

  async sign(message) {
    const sig = await ed.signAsync(message, this._privateKey);
    return new Signature(new Uint8Array(sig));
  }
}
