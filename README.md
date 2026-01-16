# Chainge Kernel (JavaScript)

Canonical JavaScript implementation of the Chainge Kernel - cryptographic receipts for building verifiable DAGs.

## Overview

The Chainge Kernel provides a minimal, cryptographically-secure primitive for creating signed, content-addressed receipts. These receipts form the foundation of verifiable data structures in the Chainge protocol.

## Features

- **Ed25519 Signatures**: Deterministic signatures (RFC 8032) via @noble/ed25519
- **DAG-CBOR Encoding**: Canonical byte-perfect serialization
- **Content Addressing**: SHA-256 based receipt IDs with domain separation
- **CIDv1 Generation**: IPFS-compatible content identifiers
- **Cross-Platform**: Byte-compatible with Rust, Swift, TypeScript, Go, Python, Kotlin, Java, R, and C# implementations

## Installation

### npm (coming soon)

```bash
npm install chainge-kernel
```

### From Source

```bash
git clone https://github.com/ericyarmo/Chainge-Kernel.js.git
cd Chainge-Kernel.js
npm install
```

## Quick Start

```javascript
import { Keypair, Receipt, ReceiptId } from 'chainge-kernel';

// Generate a new keypair
const keypair = await Keypair.generate();

// Create a receipt
const receipt = await Receipt.create(
  keypair,
  'example/v1',
  [],
  new TextEncoder().encode('Hello, Chainge!')
);

// Verify the receipt
await receipt.verify();

// Get the content-addressed ID
const id = receipt.id();
console.log(`Receipt ID: ${id.hex}`);

// Get CIDv1 for IPFS
const cid = receipt.cid();
console.log(`CID: ${cid}`);

// Serialize to bytes
const bytes = receipt.toBytes();

// Deserialize (verifies signature automatically)
const decoded = await Receipt.fromBytes(bytes);
```

## API Reference

### Keypair

```javascript
// Generate random keypair
const keypair = await Keypair.generate();

// Create from 32-byte seed (deterministic)
const seed = new Uint8Array(32);
// ... fill seed
const keypair = await Keypair.fromSeed(seed);

// Get public key
const author = keypair.author;
```

### Receipt

```javascript
// Create and sign
const receipt = await Receipt.create(
  keypair,           // Signing keypair
  'schema/v1',       // Schema URI (ASCII, max 256 bytes)
  refs,              // Array<ReceiptId> (max 128, auto-sorted)
  payload            // Uint8Array (max 64KB)
);

// Decode from bytes (verifies signature)
const receipt = await Receipt.fromBytes(bytes);

// Properties
receipt.author      // Author (Ed25519 public key)
receipt.schema      // string (schema URI)
receipt.refs        // Array<ReceiptId> (sorted)
receipt.payload     // Uint8Array
receipt.signature   // Signature

// Methods
await receipt.verify()  // Verify signature (throws InvalidSignatureError)
receipt.id()            // Get ReceiptId
receipt.cid()           // Get CIDv1 string
receipt.toBytes()       // Serialize to CBOR
```

### Type Wrappers

```javascript
// 32-byte receipt identifier
const id = ReceiptId.fromBytes(bytes);
const id = ReceiptId.fromHex('abcd...');
id.hex          // Hex string
id.toBytes()    // Uint8Array
id.isZero       // Check if zero ID

// 32-byte public key
const author = Author.fromBytes(bytes);
const author = Author.fromHex('abcd...');
author.hex          // Hex string
author.toBytes()    // Uint8Array
await author.verify(message, signature)  // Verify signature

// 64-byte signature
const sig = Signature.fromBytes(bytes);
const sig = Signature.fromHex('abcd...');
sig.hex         // Hex string
sig.toBytes()   // Uint8Array
```

## Constraints

| Field | Limit |
|-------|-------|
| Schema | 256 bytes, ASCII only |
| Refs | 128 max, sorted, no duplicates |
| Payload | 64 KB |

## Errors

```javascript
// Schema validation
SchemaTooLongError    // Schema exceeds 256 bytes
SchemaNotAsciiError   // Schema contains non-ASCII

// Refs validation
TooManyRefsError      // More than 128 refs
RefsDuplicateError    // Duplicate refs

// Payload validation
PayloadTooLargeError  // Payload exceeds 64KB

// Cryptographic errors
InvalidSignatureError // Signature verification failed
```

## Cryptographic Details

### Domain Separation

- **Signing**: `"chainge/receipt-sig/v1"` (22 bytes) prepended to content
- **ID Computation**: `"chainge/receipt-id/v1"` (21 bytes) prepended before hashing

### CBOR Key Order

Keys are sorted by their CBOR-encoded bytes (RFC 8949 canonical):
1. `refs` (4 bytes)
2. `author` (6 bytes)
3. `schema` (6 bytes, 's' > 'a')
4. `payload` (7 bytes)
5. `signature` (9 bytes)

### CIDv1 Format

```
"b" + base32lower(0x01 || 0x71 || 0x12 || 0x20 || sha256(receipt_bytes))
      CIDv1   dag-cbor sha2-256  32 bytes
```

## Testing

```bash
npm test
```

The test suite includes:
- 12 unit tests for core functionality
- 10 golden vector tests ensuring cross-platform compatibility

## Requirements

- Node.js 18+ (for built-in test runner and ES modules)

## Dependencies

- @noble/ed25519 (Ed25519 signatures)

## License

MIT License - see [LICENSE](LICENSE)

## Related Implementations

- [Rust](https://github.com/ericyarmo/Kernel) (reference)
- [Swift](https://github.com/ericyarmo/Chainge-Kernel.swift)
- [TypeScript](https://github.com/ericyarmo/Chainge-Kernel.ts)
- [Go](https://github.com/ericyarmo/Chainge-Kernel.golang)
- [Python](https://github.com/ericyarmo/Chainge-Kernel.py)
- [Kotlin](https://github.com/ericyarmo/Chainge-Kernel.kotlin)
- [Java](https://github.com/ericyarmo/Chainge-Kernel.java)
- [R](https://github.com/ericyarmo/Chainge-Kernel.R)
- [C#](https://github.com/ericyarmo/Chainge-Kernel.csharp)
