<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    InputException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Enums\SigningAlgorithm;
use FediE2EE\PKD\Crypto\Protocol\{
    Actions\AddKey,
    Actions\Checkpoint,
    Bundle,
    ProtocolPayload,
    EncryptedProtocolMessageInterface,
    ProtocolMessageInterface,
    SignedMessage
};
use ParagonIE\PQCrypto\Compat;
use FediE2EE\PKD\Crypto\{
    PublicKey,
    SecretKey,
    SymmetricKey
};
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(SignedMessage::class)]
class SignedMessageTest extends TestCase
{
    /**
     * @throws Throwable
     */
    private static function encryptedAddKey(PublicKey $pk, string $root): EncryptedProtocolMessageInterface
    {
        $keys = (new AttributeKeyMap())
            ->addRandomKey('actor')
            ->addRandomKey('public-key');
        return (new AddKey('https://example.com/@alice', $pk))->encrypt($keys, $root);
    }

    /**
     * @throws Throwable
     */
    public function testSignRejectsPlaintextAddKey(): void
    {
        $sk = SecretKey::generate();
        $plaintext = new AddKey('https://example.com/alice', $sk->getPublicKey());
        $this->expectException(InputException::class);
        SignedMessage::init($plaintext, 'pkd-mr-v1:test', $sk);
    }

    /**
     * @throws Throwable
     */
    public function testSignVerify(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = new SignedMessage(
            self::encryptedAddKey($pk, $recent),
            $recent
        );
        $signature = $sm->sign($sk);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9-_]{3226,3228}$/', $signature);
        $decoded = Base64UrlSafe::decodeNoPadding($signature);
        $this->assertSame(Compat::MLDSA44_SIGNATURE_BYTES, mb_strlen($decoded, '8bit'));
        $this->assertTrue($sm->verify($pk));
    }

    /**
     * @throws Throwable
     */
    public function testWithEncryption(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $map = (new AttributeKeyMap())
            ->addKey('actor', SymmetricKey::generate())
            ->addKey('public-key', SymmetricKey::generate());

        // Repeated encryption of one message should yield distinct signed records.
        $plaintext = new AddKey('https://example.com/@alice', $pk);
        $encrypted = $plaintext->encrypt($map, $recent);

        $sm1 = SignedMessage::init($plaintext->encrypt($map, $recent), $recent, $sk);
        $sm2 = SignedMessage::init($encrypted, $recent, $sk);
        $this->assertNotSame($sm1->jsonSerialize(), $sm2->jsonSerialize());
        $this->assertNotSame($sm1->getSignature(), $sm2->getSignature());

        // Let's ensure it decrypts as expected:
        $decrypted = $sm2->getDecryptedContents($map);
        $this->assertArrayHasKey('!pkd-context', $decrypted);
        $this->assertArrayHasKey('action', $decrypted);
        $this->assertArrayHasKey('message', $decrypted);
        $this->assertArrayHasKey('recent-merkle-root', $decrypted);
        $this->assertIsString($decrypted['!pkd-context']);
        $this->assertIsString($decrypted['action']);
        $this->assertIsArray($decrypted['message']);
        $this->assertIsString($decrypted['recent-merkle-root']);
        $this->assertSame('AddKey', $decrypted['action']);
        $this->assertSame('https://example.com/@alice', $decrypted['message']['actor']);
        $this->assertSame($pk->toString(), $decrypted['message']['public-key']);
        $this->assertSame($recent, $decrypted['recent-merkle-root']);
    }

    /**
     * @throws Throwable
     */
    public function testToArrayContainsPkdContext(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = SignedMessage::init(
            self::encryptedAddKey($pk, $recent),
            $recent,
            $sk
        );

        $array = $sm->toArray();

        // Verify !pkd-context key exists and has correct value
        $this->assertArrayHasKey('!pkd-context', $array);
        $this->assertSame(SignedMessage::PKD_CONTEXT, $array['!pkd-context']);

        // Verify all required keys exist with correct association
        $this->assertArrayHasKey('action', $array);
        $this->assertSame('AddKey', $array['action']);

        $this->assertArrayHasKey('message', $array);
        $this->assertIsArray($array['message']);

        $this->assertArrayHasKey('recent-merkle-root', $array);
        $this->assertIsString($array['recent-merkle-root']);

        $this->assertArrayHasKey('signature', $array);
        $this->assertIsString($array['signature']);
    }

    /**
     * @throws Throwable
     */
    public function testJsonSerializeMatchesToArray(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = SignedMessage::init(
            self::encryptedAddKey($pk, $recent),
            $recent,
            $sk
        );

        $this->assertSame($sm->toArray(), $sm->jsonSerialize());
    }

    /**
     * @throws Throwable
     */
    public function testJsonOutputStructure(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = SignedMessage::init(
            self::encryptedAddKey($pk, $recent),
            $recent,
            $sk
        );

        $json = json_encode($sm);
        $this->assertIsString($json);

        $decoded = json_decode($json, true);
        $this->assertIsArray($decoded);

        // Verify JSON structure
        $this->assertArrayHasKey('!pkd-context', $decoded);
        $this->assertArrayHasKey('action', $decoded);
        $this->assertArrayHasKey('message', $decoded);
        $this->assertArrayHasKey('recent-merkle-root', $decoded);
        $this->assertArrayHasKey('signature', $decoded);

        // Verify key-value association is correct (not using > instead of =>)
        $this->assertSame(SignedMessage::PKD_CONTEXT, $decoded['!pkd-context']);
        $this->assertSame('AddKey', $decoded['action']);
    }

    /**
     * @throws Throwable
     */
    public function testGetSignatureThrowsWhenUnsigned(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = new SignedMessage(
            new AddKey('https://example.com/@alice', $pk),
            $recent
        );

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('Protocol Message is not signed');
        $sm->getSignature();
    }

    /**
     * @throws Throwable
     */
    public function testVerifyThrowsWhenUnsigned(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = new SignedMessage(
            new AddKey('https://example.com/@alice', $pk),
            $recent
        );

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('Protocol Message is not signed');
        $sm->verify($pk);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyWithExplicitSignature(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $addKey = self::encryptedAddKey($pk, $recent);
        $sm = new SignedMessage(
            $addKey,
            $recent
        );

        // Sign and get signature
        $signature = $sm->sign($sk);

        // Create new message and verify with explicit signature
        $sm2 = new SignedMessage(
            $addKey,
            $recent
        );
        $this->assertTrue($sm2->verify($pk, $signature));
    }

    /**
     * @throws Throwable
     */
    public function testGetInnerMessage(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $sm = new SignedMessage($addKey, $recent);

        $this->assertSame($addKey, $sm->getInnerMessage());
    }

    /**
     * @throws Throwable
     */
    public function testEncryptThrowsWhenAlreadyEncrypted(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $map = (new AttributeKeyMap())
            ->addKey('actor', SymmetricKey::generate())
            ->addKey('public-key', SymmetricKey::generate());

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $encrypted = $addKey->encrypt($map, $recent);
        $sm = new SignedMessage($encrypted, $recent);

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('message is already encrypted');
        $sm->encrypt($map);
    }

    /**
     * @throws Throwable
     */
    public function testDecryptThrowsWhenNotEncrypted(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $map = (new AttributeKeyMap())
            ->addKey('actor', SymmetricKey::generate())
            ->addKey('public-key', SymmetricKey::generate());

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $sm = new SignedMessage($addKey, $recent);

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('message is not encrypted');
        $sm->decrypt($map);
    }

    /**
     * @throws Throwable
     */
    public function testEncodeForSigningContainsPkdContext(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = new SignedMessage(
            new AddKey('https://example.com/@alice', $pk),
            $recent
        );

        $encoded = $sm->encodeForSigning();
        $this->assertStringContainsString('!pkd-context', $encoded);
        $this->assertStringContainsString(SignedMessage::PKD_CONTEXT, $encoded);
    }

    /**
     * @throws Throwable
     */
    public function testEncodeForSigningInvalidChars(): void
    {
        $recent = random_bytes(32);
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $dummy = new class() implements ProtocolMessageInterface {
            public function getAction(): string
            {
                return '';
            }

            public function toArray(): array
            {
                return ['invalid' => "\xff"];
            }

            public function jsonSerialize(): string
            {
                return random_bytes(32);
            }

            public function encrypt(AttributeKeyMap $keyMap, string $recentMerkleRoot): EncryptedProtocolMessageInterface
            {
                throw new NotImplementedException();
            }
        };
        $sm = new SignedMessage($dummy, $recent);
        $this->expectException(\JsonException::class);
        $sm->encodeForSigning();
    }

    /**
     * @throws Throwable
     */
    public function testGetRecentMerkleRootIsPublic(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $sm = new SignedMessage(
            new AddKey('https://example.com/@alice', $pk),
            $recent
        );

        $encodedRoot = $sm->getRecentMerkleRoot();
        $this->assertIsString($encodedRoot);
        $this->assertNotEmpty($encodedRoot);

        $this->assertSame($recent, $encodedRoot);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyStoresExplicitSignatureOnSuccess(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();

        $addKey = self::encryptedAddKey($pk, $recent);
        // Sign one message to obtain a valid signature
        $sm1 = SignedMessage::init(
            $addKey,
            $recent,
            $sk
        );
        $sig = $sm1->getSignature();

        // Create a second unsigned message with identical content
        $sm2 = new SignedMessage(
            $addKey,
            $recent
        );

        // Before verify, getSignature() throws
        $threwBefore = false;
        try {
            $sm2->getSignature();
        } catch (CryptoException) {
            $threwBefore = true;
        }
        $this->assertTrue($threwBefore, 'getSignature should throw before verify');

        // Verify with explicit signature — should succeed
        $this->assertTrue($sm2->verify($pk, $sig));

        // After successful verify, signature must be stored
        $this->assertSame($sig, $sm2->getSignature());
    }

    /**
     * @throws Throwable
     */
    public function testVerifyDoesNotMutateOnFailure(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $sk1 = SecretKey::generate();
        $sk2 = SecretKey::generate();
        $pk2 = $sk2->getPublicKey();

        // Sign with sk1
        $addKey = self::encryptedAddKey($pk2, $recent);
        $sm = SignedMessage::init(
            $addKey,
            $recent,
            $sk1
        );
        $sig = $sm->getSignature();

        // Create unsigned message, try to verify with wrong key
        $sm2 = new SignedMessage(
            $addKey,
            $recent
        );

        // Verify with an explicit signature from sk1 using pk2
        // This should fail since sk1 != sk2
        $result = $sm2->verify($pk2, $sig);
        $this->assertFalse($result);

        // The object should NOT have the signature set
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('Protocol Message is not signed');
        $sm2->getSignature();
    }

    /**
     * @throws Throwable
     */
    public function testSignRejectsDisallowedAlgorithm(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $ed = SecretKey::generate(SigningAlgorithm::ED25519);
        $mldsa = SecretKey::generate(SigningAlgorithm::MLDSA44);
        // Inner message uses an allowed key so the AddKey construction itself is fine
        $sm = new SignedMessage(
            new AddKey('https://example.com/@alice', $mldsa->getPublicKey()),
            $recent
        );

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('ed25519 is not permitted');
        $sm->sign($ed);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyRejectsDisallowedAlgorithm(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $mldsa = SecretKey::generate(SigningAlgorithm::MLDSA44);
        $ed = SecretKey::generate(SigningAlgorithm::ED25519);

        $sm = SignedMessage::init(
            self::encryptedAddKey($mldsa->getPublicKey(), $recent),
            $recent,
            $mldsa
        );

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('ed25519 is not permitted');
        $sm->verify($ed->getPublicKey());
    }

    /**
     * @throws Throwable
     */
    public function testFromBundlePreservesWireExtensionsWhenSigningCheckpoint(): void
    {
        $sk = SecretKey::generate();
        $checkpoint = new Checkpoint(
            'a',
            'root-a',
            $sk->getPublicKey(),
            'b',
            'root-b'
        );
        $wire = $checkpoint->toArray() + ['extension' => ['extra' => true]];
        $bundle = new Bundle('Checkpoint', $wire, '', '', new AttributeKeyMap());
        $signed = $bundle->toSignedMessage();
        $input = ProtocolPayload::ordinaryInput('Checkpoint', (object) $wire, '');

        $this->assertSame($checkpoint->toArray(), $signed->getInnerMessage()->toArray());
        $this->assertSame($input, $signed->encodeForSigning());
        $signature = $signed->sign($sk);
        $this->assertTrue($sk->getPublicKey()->verify(Base64UrlSafe::decodeNoPadding($signature), $input));
        $this->assertSame($wire, $signed->toArray()['message']);
    }
}
