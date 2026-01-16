// Receipt class for Chainge Kernel

import {
  MAX_SCHEMA_LEN,
  MAX_REFS,
  MAX_PAYLOAD_LEN,
} from './constants.js';

import {
  canonicalContent,
  signMessage,
  idMessage,
  encodeReceipt,
  decodeReceipt,
} from './cbor.js';

import {
  sha256,
  generateCid,
  ReceiptId,
  Author,
  Signature,
  toHex,
} from './crypto.js';

// Custom errors
export class SchemaTooLongError extends Error {
  constructor() {
    super(`Schema exceeds ${MAX_SCHEMA_LEN} bytes`);
    this.name = 'SchemaTooLongError';
  }
}

export class SchemaNotAsciiError extends Error {
  constructor() {
    super('Schema must be ASCII only');
    this.name = 'SchemaNotAsciiError';
  }
}

export class TooManyRefsError extends Error {
  constructor() {
    super(`Refs exceed maximum of ${MAX_REFS}`);
    this.name = 'TooManyRefsError';
  }
}

export class RefsDuplicateError extends Error {
  constructor() {
    super('Duplicate refs detected');
    this.name = 'RefsDuplicateError';
  }
}

export class RefsNotSortedError extends Error {
  constructor() {
    super('Refs must be sorted');
    this.name = 'RefsNotSortedError';
  }
}

export class PayloadTooLargeError extends Error {
  constructor() {
    super(`Payload exceeds ${MAX_PAYLOAD_LEN} bytes`);
    this.name = 'PayloadTooLargeError';
  }
}

export class InvalidSignatureError extends Error {
  constructor() {
    super('Signature verification failed');
    this.name = 'InvalidSignatureError';
  }
}

// Compare byte arrays
function compareBytes(a, b) {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

// Validate schema
function validateSchema(schema) {
  const bytes = new TextEncoder().encode(schema);
  if (bytes.length > MAX_SCHEMA_LEN) {
    throw new SchemaTooLongError();
  }
  // Check ASCII (all bytes < 128)
  for (const b of bytes) {
    if (b >= 128) {
      throw new SchemaNotAsciiError();
    }
  }
}

// Validate and sort refs
function validateAndSortRefs(refs) {
  if (refs.length > MAX_REFS) {
    throw new TooManyRefsError();
  }

  // Sort refs by bytes
  const sorted = refs.slice().sort((a, b) => compareBytes(a.toBytes(), b.toBytes()));

  // Check for duplicates
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i].equals(sorted[i - 1])) {
      throw new RefsDuplicateError();
    }
  }

  return sorted;
}

// Validate payload
function validatePayload(payload) {
  if (payload.length > MAX_PAYLOAD_LEN) {
    throw new PayloadTooLargeError();
  }
}

// Receipt class
export class Receipt {
  constructor(author, schema, refs, payload, signature) {
    this._author = author;
    this._schema = schema;
    this._refs = refs;
    this._payload = payload;
    this._signature = signature;
    this._cachedBytes = null;
    this._cachedId = null;
  }

  get author() {
    return this._author;
  }

  get schema() {
    return this._schema;
  }

  get refs() {
    return this._refs;
  }

  get payload() {
    return this._payload;
  }

  get signature() {
    return this._signature;
  }

  // Create a new receipt (async due to signing)
  static async create(keypair, schema, refs, payload) {
    validateSchema(schema);
    const sortedRefs = validateAndSortRefs(refs);
    validatePayload(payload);

    const author = keypair.author;
    const refBytes = sortedRefs.map(r => r.toBytes());

    // Create canonical content
    const content = canonicalContent(author.toBytes(), schema, refBytes, payload);

    // Create message to sign
    const message = signMessage(content);

    // Sign
    const signature = await keypair.sign(message);

    return new Receipt(author, schema, sortedRefs, new Uint8Array(payload), signature);
  }

  // Decode from bytes (async due to verification)
  static async fromBytes(bytes) {
    const { author, schema, refs, payload, signature } = decodeReceipt(bytes);

    const authorObj = Author.fromBytes(author);
    const refsObjs = refs.map(r => ReceiptId.fromBytes(r));
    const signatureObj = Signature.fromBytes(signature);

    const receipt = new Receipt(authorObj, schema, refsObjs, payload, signatureObj);

    // Verify signature
    await receipt.verify();

    return receipt;
  }

  // Verify signature
  async verify() {
    const refBytes = this._refs.map(r => r.toBytes());
    const content = canonicalContent(this._author.toBytes(), this._schema, refBytes, this._payload);
    const message = signMessage(content);

    const valid = await this._author.verify(message, this._signature);
    if (!valid) {
      throw new InvalidSignatureError();
    }
  }

  // Serialize to bytes
  toBytes() {
    if (!this._cachedBytes) {
      const refBytes = this._refs.map(r => r.toBytes());
      this._cachedBytes = encodeReceipt(
        this._author.toBytes(),
        this._schema,
        refBytes,
        this._payload,
        this._signature.toBytes()
      );
    }
    return new Uint8Array(this._cachedBytes);
  }

  // Get receipt ID
  id() {
    if (!this._cachedId) {
      const bytes = this.toBytes();
      const message = idMessage(bytes);
      const hash = sha256(message);
      this._cachedId = ReceiptId.fromBytes(hash);
    }
    return this._cachedId;
  }

  // Get CIDv1 string
  cid() {
    const bytes = this.toBytes();
    const hash = sha256(bytes);
    return generateCid(bytes, hash);
  }
}
