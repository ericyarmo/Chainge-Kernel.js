// Chainge Kernel - JavaScript Implementation
// Cryptographic receipts for building verifiable DAGs

export {
  SIGN_DOMAIN,
  ID_DOMAIN,
  MAX_SCHEMA_LEN,
  MAX_REFS,
  MAX_PAYLOAD_LEN,
} from './constants.js';

export {
  canonicalContent,
  signMessage,
  idMessage,
  encodeReceipt,
  decodeReceipt,
} from './cbor.js';

export {
  toHex,
  fromHex,
  sha256,
  base32Encode,
  generateCid,
  ReceiptId,
  Author,
  Signature,
  Keypair,
} from './crypto.js';

export {
  Receipt,
  SchemaTooLongError,
  SchemaNotAsciiError,
  TooManyRefsError,
  RefsDuplicateError,
  RefsNotSortedError,
  PayloadTooLargeError,
  InvalidSignatureError,
} from './receipt.js';
