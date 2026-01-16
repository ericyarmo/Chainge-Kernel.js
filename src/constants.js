// Protocol constants for Chainge Kernel

// Domain separation prefixes
export const SIGN_DOMAIN = new TextEncoder().encode('chainge/receipt-sig/v1'); // 22 bytes
export const ID_DOMAIN = new TextEncoder().encode('chainge/receipt-id/v1');     // 21 bytes

// Limits
export const MAX_SCHEMA_LEN = 256;
export const MAX_REFS = 128;
export const MAX_PAYLOAD_LEN = 65536; // 64 KB

// CID constants
export const CID_VERSION = 0x01;
export const DAG_CBOR_CODEC = 0x71;
export const SHA256_CODE = 0x12;
export const SHA256_LEN = 0x20;
