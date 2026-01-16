import { test, describe } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

import {
  Keypair,
  Receipt,
  ReceiptId,
  Author,
  Signature,
  toHex,
  fromHex,
  canonicalContent,
  signMessage,
  SIGN_DOMAIN,
  ID_DOMAIN,
  MAX_SCHEMA_LEN,
  MAX_REFS,
  MAX_PAYLOAD_LEN,
  SchemaTooLongError,
  SchemaNotAsciiError,
  TooManyRefsError,
  RefsDuplicateError,
  PayloadTooLargeError,
} from '../src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Unit tests
describe('Kernel Tests', () => {
  test('should create and verify receipt', async () => {
    const keypair = await Keypair.generate();
    const receipt = await Receipt.create(
      keypair,
      'test/v1',
      [],
      new TextEncoder().encode('hello')
    );

    // Should not throw
    await receipt.verify();

    assert.deepStrictEqual(receipt.author, keypair.author);
    assert.strictEqual(receipt.schema, 'test/v1');
    assert.strictEqual(receipt.refs.length, 0);
    assert.strictEqual(new TextDecoder().decode(receipt.payload), 'hello');
  });

  test('should produce deterministic IDs', async () => {
    const seed = new Uint8Array(32).fill(0x42);
    const keypair = await Keypair.fromSeed(seed);
    const receipt = await Receipt.create(
      keypair,
      'test/v1',
      [],
      new TextEncoder().encode('hello')
    );

    const id1 = receipt.id();
    const id2 = receipt.id();
    assert.strictEqual(id1.hex, id2.hex);
  });

  test('should roundtrip encode decode', async () => {
    const keypair = await Keypair.generate();
    const refBytes = new Uint8Array(32).fill(0xab);
    const refId = ReceiptId.fromBytes(refBytes);

    const original = await Receipt.create(
      keypair,
      'test/v1',
      [refId],
      new TextEncoder().encode('hello world')
    );

    const bytes = original.toBytes();
    const decoded = await Receipt.fromBytes(bytes);

    assert.strictEqual(original.id().hex, decoded.id().hex);
    assert.deepStrictEqual(original.author.toBytes(), decoded.author.toBytes());
    assert.strictEqual(original.schema, decoded.schema);
    assert.strictEqual(original.refs.length, decoded.refs.length);
    assert.deepStrictEqual(original.payload, decoded.payload);
  });

  test('should auto sort refs', async () => {
    const keypair = await Keypair.generate();
    const ref1 = ReceiptId.fromBytes(new Uint8Array(32).fill(0xaa));
    const ref2 = ReceiptId.fromBytes(new Uint8Array(32).fill(0xbb));

    // Wrong order - should be auto-sorted
    const receipt = await Receipt.create(
      keypair,
      'test/v1',
      [ref2, ref1],
      new TextEncoder().encode('payload')
    );

    // Verify refs are now sorted
    assert.strictEqual(receipt.refs[0].hex, ref1.hex);
    assert.strictEqual(receipt.refs[1].hex, ref2.hex);
  });

  test('should reject duplicate refs', async () => {
    const keypair = await Keypair.generate();
    const ref1 = ReceiptId.fromBytes(new Uint8Array(32).fill(0xaa));

    await assert.rejects(
      async () => {
        await Receipt.create(
          keypair,
          'test/v1',
          [ref1, ref1],
          new TextEncoder().encode('payload')
        );
      },
      RefsDuplicateError
    );
  });

  test('should reject non-ASCII schema', async () => {
    const keypair = await Keypair.generate();

    // ASCII schema should work
    await Receipt.create(keypair, 'test/v1', [], new TextEncoder().encode('hello'));

    // Non-ASCII schema must be rejected
    await assert.rejects(
      async () => {
        await Receipt.create(keypair, 'test/v1/😀', [], new TextEncoder().encode('hello'));
      },
      SchemaNotAsciiError
    );
  });

  test('should reject schema too long', async () => {
    const keypair = await Keypair.generate();
    const longSchema = 'x'.repeat(MAX_SCHEMA_LEN + 1);

    await assert.rejects(
      async () => {
        await Receipt.create(keypair, longSchema, [], new Uint8Array(0));
      },
      SchemaTooLongError
    );
  });

  test('should reject too many refs', async () => {
    const keypair = await Keypair.generate();
    const refs = [];
    for (let i = 0; i < MAX_REFS + 1; i++) {
      const refBytes = new Uint8Array(32);
      refBytes[0] = i & 0xff;
      refBytes[1] = (i >> 8) & 0xff;
      refs.push(ReceiptId.fromBytes(refBytes));
    }

    await assert.rejects(
      async () => {
        await Receipt.create(keypair, 'test/v1', refs, new Uint8Array(0));
      },
      TooManyRefsError
    );
  });

  test('should reject payload too large', async () => {
    const keypair = await Keypair.generate();
    const payload = new Uint8Array(MAX_PAYLOAD_LEN + 1);

    await assert.rejects(
      async () => {
        await Receipt.create(keypair, 'test/v1', [], payload);
      },
      PayloadTooLargeError
    );
  });

  test('should generate valid CID format', async () => {
    const seed = new Uint8Array(32).fill(0x42);
    const keypair = await Keypair.fromSeed(seed);
    const receipt = await Receipt.create(
      keypair,
      'test/v1',
      [],
      new TextEncoder().encode('hello')
    );

    const cid = receipt.cid();

    // CID should start with 'b' (base32 multibase prefix)
    assert.ok(cid.startsWith('b'));
    // Should be lowercase
    assert.strictEqual(cid, cid.toLowerCase());
  });

  test('should have correct domain prefixes', () => {
    assert.strictEqual(new TextDecoder().decode(SIGN_DOMAIN), 'chainge/receipt-sig/v1');
    assert.strictEqual(SIGN_DOMAIN.length, 22);

    assert.strictEqual(new TextDecoder().decode(ID_DOMAIN), 'chainge/receipt-id/v1');
    assert.strictEqual(ID_DOMAIN.length, 21);
  });

  test('should roundtrip hex encoding', () => {
    const original = new Uint8Array([0x00, 0x01, 0x0f, 0x10, 0xff]);
    const hex = toHex(original);
    assert.strictEqual(hex, '00010f10ff');

    const decoded = fromHex(hex);
    assert.deepStrictEqual(decoded, original);
  });
});

// Golden vector tests
describe('Golden Vector Tests', () => {
  const vectorFile = JSON.parse(
    readFileSync(join(__dirname, 'golden_vectors.json'), 'utf-8')
  );
  const vectors = vectorFile.vectors;

  test('should have 10 vectors', () => {
    assert.strictEqual(vectors.length, 10);
  });

  test('should pass all golden vectors', async () => {
    for (const v of vectors) {
      // Parse seed and create keypair
      const seed = fromHex(v.author_seed);
      const keypair = await Keypair.fromSeed(seed);

      // Verify author matches
      assert.strictEqual(keypair.author.hex, v.author_pk, `author mismatch for ${v.name}`);

      // Parse refs
      const refs = v.refs.map(r => ReceiptId.fromHex(r));

      // Parse payload
      const payload = fromHex(v.payload);

      // Test canonical content
      const refBytes = refs.map(r => r.toBytes());
      const contentBytes = canonicalContent(keypair.author.toBytes(), v.schema, refBytes, payload);
      assert.strictEqual(toHex(contentBytes), v.content_bytes, `content_bytes mismatch for ${v.name}`);

      // Test signed message (pre-hash form)
      const fullMsg = signMessage(contentBytes);
      assert.strictEqual(toHex(fullMsg), v.signed_message, `signed_message mismatch for ${v.name}`);

      // Create receipt
      const receipt = await Receipt.create(keypair, v.schema, refs, payload);

      // Test signature
      assert.strictEqual(receipt.signature.hex, v.signature, `signature mismatch for ${v.name}`);

      // Test receipt bytes
      assert.strictEqual(toHex(receipt.toBytes()), v.receipt_bytes, `receipt_bytes mismatch for ${v.name}`);

      // Test receipt ID
      assert.strictEqual(receipt.id().hex, v.receipt_id, `receipt_id mismatch for ${v.name}`);

      // Test CID
      assert.strictEqual(receipt.cid(), v.cid, `cid mismatch for ${v.name}`);

      // Test verification - should not throw
      await receipt.verify();

      // Test roundtrip
      const decoded = await Receipt.fromBytes(receipt.toBytes());
      assert.strictEqual(receipt.id().hex, decoded.id().hex, `roundtrip id mismatch for ${v.name}`);
    }
  });
});
