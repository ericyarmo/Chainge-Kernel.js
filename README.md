# Kernel (JavaScript)

Cryptographic receipts for portable, verifiable memory.

## What It Is

A receipt is a signed attestation:

```javascript
const receipt = {
  author: Uint8Array,    // Ed25519 public key (32 bytes)
  schema: String,        // Payload type identifier (≤256 bytes)
  refs: [Uint8Array],    // Links to other receipts (sorted, ≤128)
  payload: Uint8Array,   // Opaque content (≤64KB)
  signature: Uint8Array  // Ed25519 signature (64 bytes)
};
```

Properties:
- **Signed** - Cryptographic proof of authorship
- **Immutable** - Content-addressed, can't be changed
- **Linkable** - Refs create DAGs (chains, merges, witnesses)
- **Portable** - Verify anywhere, no network required

## Install

```bash
npm install chainge-kernel
```

## Usage

```javascript
import { Keypair, Receipt } from 'chainge-kernel';

// Create keypair
const keypair = await Keypair.generate();
// const keypair = await Keypair.fromSeed(seed);  // deterministic

// Create receipt
const receipt = await Receipt.create(
  keypair,
  'example/v1',
  [],  // refs
  new TextEncoder().encode('hello')
);

// Verify
await receipt.verify();

// Serialize
const bytes = receipt.toBytes();
const decoded = await Receipt.fromBytes(bytes);

// Get IDs
const receiptId = receipt.id();  // 32-byte hash
const cid = receipt.cid();       // IPFS CIDv1
```

## Encoding

DAG-CBOR with deterministic key ordering:
- Keys: `refs` < `author` < `schema` < `payload` < `signature`
- Refs sorted lexicographically, no duplicates

Domain separation:
- Signing: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- Receipt ID: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Test Vectors

`tests/golden_vectors.json` contains 10 vectors.

```bash
npm test
```

## Other Implementations

| Language | Repository |
|----------|------------|
| Rust | [github.com/ericyarmo/Chainge-Kernel](https://github.com/ericyarmo/Chainge-Kernel) |
| TypeScript | [github.com/ericyarmo/ChaingeKernelTS](https://github.com/ericyarmo/ChaingeKernelTS) |
| Swift | [github.com/ericyarmo/ChaingeKernelSwift](https://github.com/ericyarmo/ChaingeKernelSwift) |
| Go | [github.com/ericyarmo/ChaingeKernelGo](https://github.com/ericyarmo/ChaingeKernelGo) |
| Kotlin | [github.com/ericyarmo/ChaingeKernelKotlin](https://github.com/ericyarmo/ChaingeKernelKotlin) |
| Java | [github.com/ericyarmo/ChaingeKernelJava](https://github.com/ericyarmo/ChaingeKernelJava) |
| Python | [github.com/ericyarmo/ChaingeKernelPy](https://github.com/ericyarmo/ChaingeKernelPy) |
| C# | [github.com/ericyarmo/ChaingeKernelCSharp](https://github.com/ericyarmo/ChaingeKernelCSharp) |
| R | [github.com/ericyarmo/ChaingeKernelR](https://github.com/ericyarmo/ChaingeKernelR) |

## License

MIT

## Contact

chaingestl@gmail.com
