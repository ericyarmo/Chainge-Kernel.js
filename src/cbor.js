// DAG-CBOR canonical encoder/decoder for Chainge Kernel

import { SIGN_DOMAIN, ID_DOMAIN } from './constants.js';

// CBOR major types
const MAJOR_UNSIGNED = 0;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const MAJOR_MAP = 5;

// Encode unsigned integer with minimal bytes
function encodeUnsigned(n) {
  if (n < 24) {
    return new Uint8Array([n]);
  } else if (n < 256) {
    return new Uint8Array([24, n]);
  } else if (n < 65536) {
    return new Uint8Array([25, (n >> 8) & 0xff, n & 0xff]);
  } else if (n < 4294967296) {
    return new Uint8Array([26, (n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
  } else {
    throw new Error('Integer too large');
  }
}

// Encode type header with length
function encodeHeader(majorType, length) {
  const header = encodeUnsigned(length);
  header[0] |= (majorType << 5);
  return header;
}

// Encode byte string
function encodeBytes(data) {
  const header = encodeHeader(MAJOR_BYTES, data.length);
  const result = new Uint8Array(header.length + data.length);
  result.set(header);
  result.set(data, header.length);
  return result;
}

// Encode text string
function encodeText(str) {
  const bytes = new TextEncoder().encode(str);
  const header = encodeHeader(MAJOR_TEXT, bytes.length);
  const result = new Uint8Array(header.length + bytes.length);
  result.set(header);
  result.set(bytes, header.length);
  return result;
}

// Encode array
function encodeArray(items) {
  const header = encodeHeader(MAJOR_ARRAY, items.length);
  const parts = [header, ...items];
  const totalLen = parts.reduce((sum, p) => sum + p.length, 0);
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

// Compare byte arrays lexicographically
function compareBytes(a, b) {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

// Encode map with canonical key ordering (RFC 8949)
function encodeMap(entries) {
  // Sort entries by encoded key bytes
  const sorted = entries.slice().sort((a, b) => compareBytes(a[0], b[0]));

  const header = encodeHeader(MAJOR_MAP, entries.length);
  const parts = [header];
  for (const [key, value] of sorted) {
    parts.push(key, value);
  }

  const totalLen = parts.reduce((sum, p) => sum + p.length, 0);
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

// Encode canonical receipt content (without signature)
export function canonicalContent(author, schema, refs, payload) {
  // Keys are sorted by their CBOR-encoded bytes:
  // "refs" (4 bytes) < "author" (6 bytes) < "schema" (6 bytes, 's' > 'a') < "payload" (7 bytes)
  const entries = [
    [encodeText('refs'), encodeArray(refs.map(r => encodeBytes(r)))],
    [encodeText('author'), encodeBytes(author)],
    [encodeText('schema'), encodeText(schema)],
    [encodeText('payload'), encodeBytes(payload)],
  ];
  return encodeMap(entries);
}

// Create message to sign (domain || content)
export function signMessage(contentBytes) {
  const result = new Uint8Array(SIGN_DOMAIN.length + contentBytes.length);
  result.set(SIGN_DOMAIN);
  result.set(contentBytes, SIGN_DOMAIN.length);
  return result;
}

// Create message for ID computation (domain || receipt_bytes)
export function idMessage(receiptBytes) {
  const result = new Uint8Array(ID_DOMAIN.length + receiptBytes.length);
  result.set(ID_DOMAIN);
  result.set(receiptBytes, ID_DOMAIN.length);
  return result;
}

// Encode full receipt with signature
export function encodeReceipt(author, schema, refs, payload, signature) {
  // Keys sorted by CBOR encoding: refs < author < schema < payload < signature
  const entries = [
    [encodeText('refs'), encodeArray(refs.map(r => encodeBytes(r)))],
    [encodeText('author'), encodeBytes(author)],
    [encodeText('schema'), encodeText(schema)],
    [encodeText('payload'), encodeBytes(payload)],
    [encodeText('signature'), encodeBytes(signature)],
  ];
  return encodeMap(entries);
}

// Decoder state
class DecodeState {
  constructor(data) {
    this.data = data;
    this.offset = 0;
  }

  readByte() {
    if (this.offset >= this.data.length) {
      throw new Error('Unexpected end of input');
    }
    return this.data[this.offset++];
  }

  readBytes(n) {
    if (n === 0) return new Uint8Array(0);
    if (this.offset + n > this.data.length) {
      throw new Error('Unexpected end of input');
    }
    const result = this.data.slice(this.offset, this.offset + n);
    this.offset += n;
    return result;
  }
}

// Decode type info
function decodeTypeInfo(state) {
  const byte = state.readByte();
  const majorType = byte >> 5;
  const additional = byte & 0x1f;

  let length;
  if (additional < 24) {
    length = additional;
  } else if (additional === 24) {
    length = state.readByte();
  } else if (additional === 25) {
    const b = state.readBytes(2);
    length = (b[0] << 8) | b[1];
  } else if (additional === 26) {
    const b = state.readBytes(4);
    length = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  } else {
    throw new Error(`Unsupported additional info: ${additional}`);
  }

  return { majorType, length };
}

// Decode CBOR value
function decodeValue(state) {
  const { majorType, length } = decodeTypeInfo(state);

  switch (majorType) {
    case MAJOR_UNSIGNED:
      return length;
    case MAJOR_BYTES:
      return state.readBytes(length);
    case MAJOR_TEXT:
      return new TextDecoder().decode(state.readBytes(length));
    case MAJOR_ARRAY: {
      const items = [];
      for (let i = 0; i < length; i++) {
        items.push(decodeValue(state));
      }
      return items;
    }
    case MAJOR_MAP: {
      const map = new Map();
      for (let i = 0; i < length; i++) {
        const key = decodeValue(state);
        const value = decodeValue(state);
        map.set(key, value);
      }
      return map;
    }
    default:
      throw new Error(`Unsupported major type: ${majorType}`);
  }
}

// Decode receipt from bytes
export function decodeReceipt(bytes) {
  const state = new DecodeState(bytes);
  const map = decodeValue(state);

  if (!(map instanceof Map)) {
    throw new Error('Receipt must be a CBOR map');
  }

  const author = map.get('author');
  const schema = map.get('schema');
  const refs = map.get('refs');
  const payload = map.get('payload');
  const signature = map.get('signature');

  if (!(author instanceof Uint8Array) || author.length !== 32) {
    throw new Error('Invalid author: must be 32 bytes');
  }
  if (typeof schema !== 'string') {
    throw new Error('Invalid schema: must be a string');
  }
  if (!Array.isArray(refs)) {
    throw new Error('Invalid refs: must be an array');
  }
  for (const ref of refs) {
    if (!(ref instanceof Uint8Array) || ref.length !== 32) {
      throw new Error('Invalid ref: must be 32 bytes');
    }
  }
  if (!(payload instanceof Uint8Array)) {
    throw new Error('Invalid payload: must be bytes');
  }
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new Error('Invalid signature: must be 64 bytes');
  }

  return { author, schema, refs, payload, signature };
}
