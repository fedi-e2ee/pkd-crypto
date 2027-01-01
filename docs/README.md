# Using This Library

## Easy Mode - Protocol Handler

First, you need to instantiate a Protocol Message, as well as a mapping of which symmetric key to use to encrypt each
field.

Here's an example of an AddKey message.

```php
<?php
use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Protocol\Actions\AddKey;
use FediE2EE\PKD\Crypto\SecretKey;
use FediE2EE\PKD\Crypto\SymmetricKey;

// Generate a keypair
$secretKey = SecretKey::generate();
$publicKey = $secretKey->getPublicKey();

// Create an inaugural AddKey message
$message = new AddKey(
    actor: "https://example.com/@actor",
    publicKey: $publicKey
);

// Map attributes to randomly-generated keys:
$keyMap = (new AttributeKeyMap())
    ->addKey('actor', SymmetricKey::generate())
    ->addKey('public-key', SymmetricKey::generate());
```

You'll need to grab the HPKE `EncapsKey` from the Public key Directory Server, as well as a recent Merkle Root.

```php
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HPKE\KEM\PQKEM\{
    Algorithm,
    EncapsKey
};

$valueFromServer = ""; /* ... grab from server ... */
$serverEncapsKey = new EncapsKey(Algorithm::XWing, Base64UrlSafe::decodeNoPadding($valueFromServer));
$recentMerkleRoot = ""; /* ... grab from server ... */
```

Finally, call the Protocol Handler, like so:

```php
<?php
use ParagonIE\HPKE\Factory;
use FediE2EE\PKD\Crypto\Protocol\Handler;

$handler = new Handler();
$bundle = $handler->handle($message, $secretKey, $keyMap, $recentMerkleRoot);

// HPKE encryption
$hpke = Factory::init('MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305');
$encrypted = $handler->hpkeEncrypt($bundle, $serverEncapsKey, $hpke);
```

### What Is This Doing Under The Hood?

The key map must contain exactly the encrypted attributes required by the action. For `AddKey`, both
`actor` and `public-key` are required. Call `encrypt()` before using `SignedMessage::sign()` directly.

Then, it signs the bundle of attributes (some which may be encrypted).

Next, it takes the signed attributes and symmetric keys, and serializes it as a JSON blob called a "Bundle".

Finally, it uses an HPKE library to encrypt the bundle into a Base64url-encoded binary blob. You can toss this blob
at the server and it will be decrypted.

## Easy Mode - Protocol Parser

To decrypt and parse an encrypted message, you will need the `DecapsKey` that corresponds to the `EncapsKey` that was
used to encrypt the message.

```php
<?php
use FediE2EE\PKD\Crypto\Protocol\Parser;
use ParagonIE\HPKE\HPKE;
use ParagonIE\HPKE\Interfaces\DecapsKeyInterface;
use FediE2EE\PKD\Crypto\PublicKey;

$parser = new Parser();
/**
 * @var HPKE $hpke                     HPKE container object; defines a ciphersuite
 * @var DecapsKeyInterface $decapsKey  Decapsulation Key; used to decrypt messages
 * @var PublicKey $publicKey           Public key used to verify the protocol message.
 */

$parsed = $parser->decryptAndParse($encrypted, $decapsKey, $serverEncapsKey, $hpke, $publicKey);

// You can now use these
$keyMap = $parsed->getKeyMap();
$message = $parsed->getMessage();
```

## Signatures and replay

Wire timestamps must be canonical signed 64-bit decimal strings. Only local constructors default to the current time.

Pass the original JSON to `Parser::parse($json, $authorizedActorKey)`. For an ordinary signed record, `Bundle::fromJson($json)->toSignedMessage()` exposes the signature input bytes through `encodeForSigning()`, signature verification through `verify($key)`, and the raw SHA-256 replay identifier through `replayIdentifier()`. Checkpoints use the same API. Pass the original prefixed root string when constructing messages or encrypting attributes.

For TOTP requests, `ProtocolPayload::verifyTotp($json, $operatorKey)` verifies the operation-specific signature. The consumer checks the operator, authorization, OTP, and freshness. For a standalone revocation, `Parser::parse($json)` verifies the embedded token. Persist the `version` and raw `public-key` returned by `(new Revocation())->verifiedIdentity($token)` for permanent deduplication.

## Directory entries and public proofs

The directory appends `LogEntry::sign($recordJson, $directorySecretKey)->encode()` to its tree. `ProtocolPayload::canonicalRecord()` returns the committed JSON bytes. `LogEntry::recordHash()` hashes those bytes, including the Actor signature for ordinary records.

After checking the endpoint schema and context, a client can verify a row against its independently authorized directory key and authenticated head.

```php
use FediE2EE\PKD\Crypto\Enums\ProtocolVersion;
use FediE2EE\PKD\Crypto\Merkle\{InclusionProof, Tree};
use FediE2EE\PKD\Crypto\Protocol\LogEntry;

$entry = LogEntry::fromEncoded($row['entry']);
$proof = InclusionProof::fromV1Fields($row['leaf-index'], $row['inclusion-proof']);
$size = Tree::decodeCoordinate($trustedSize);
$root = ProtocolVersion::V1->decodeMerkleRoot($trustedRoot);
$valid = $row['tree-size'] === $trustedSize
    && $row['merkle-root'] === $trustedRoot
    && $entry->verify($directoryKey, $recordJson)
    && $proof->verifyEntry($entry->encode(), $size, $root);
```

`HistoricalRecord::fromArray($httpRow)->serializeForMerkle()` reconstructs the entry from `encrypted-message`, `dir-publickeyhash`, and `dir-signature`. Both HTTP binary fields use unpadded base64url. The direct constructor accepts the legacy database representation with a hex key hash.

For continuity, construct a `ConsistencyProof` with raw path nodes and call `$proof->verifyV1($oldSize, $oldRoot, $newSize, $newRoot)` with independently authenticated integer sizes and raw roots. Use `ProtocolVersion::V1->decodeMerklePath()` for a wire-encoded path. The generic `$tree->verifyLeafHash($root, $leafHash, $size, $proof)` accepts a prehashed leaf. Use 64-bit PHP for the full range of tree coordinates. The specification currently provides history reads for reconstructing a prefix and defines no dedicated consistency-proof endpoint.

## Witnesses and disclosures

A witness signs its SHA-256 tree with `$witness->cosign($secretKey, $canonicalLogUrl)`. Verify the exact head with `Cosignature::verifyHead($witnessKey, $json, $logUrl, $decimalSize, $encodedRoot)`. `verifyCosignature()` returns the verified fields, including the timestamp used for freshness policy.

To check a disclosure, pass the exact attribute name, proposed plaintext, original recent-root string and raw encrypted field to `Version1::verifyCommitment()` on an attribute-encryption instance. Call `decryptAttribute()` with the symmetric key for full tag and commitment verification.

## Transport

Requests support `@method`, `@path` and `@authority` (requires a URI host). Responses support `@status`.
Signing rejects missing headers and unsupported components.

Create one `HttpSignature` per required label. `verify($key, $message, $requiredComponents)` checks that label's coverage. `verifyBody($key, $message, ['@status'])` additionally requires a signed `Content-Digest` containing a single SHA-256 digest and checks the complete seekable PSR-7 body. Buffer non-seekable streams before verification. Treat a false result or decoding exception as failure. When policy requires two signatures, verify both with their authorized keys.

The X-Wing factory requires `paragonie/hpke` 0.7 or later. `HPKEAdapter::default()` selects X-Wing, HKDF-SHA256, ChaCha20Poly1305. Set the wrapper's `hpke-ciphersuite` from `$adapter->suite()` and `hpke-key-id` from `$adapter->encodedKeyId($encapsKey)`. Match both fields to the authenticated key advertisement before opening. The adapter uses a fresh Base context for each call.

Consumers own key authorization, witness thresholds, durable heads and replay state. Inclusion proves enrollment at a particular prefix. Establishing the active Actor map requires verified state transitions through that prefix.
