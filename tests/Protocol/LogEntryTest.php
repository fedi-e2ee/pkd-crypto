<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\Enums\SigningAlgorithm;
use FediE2EE\PKD\Crypto\Exceptions\CryptoException;
use FediE2EE\PKD\Crypto\Protocol\LogEntry;
use FediE2EE\PKD\Crypto\SecretKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    TestWith
};
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(LogEntry::class)]
class LogEntryTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function testDirectorySignatureCommitsToTheCanonicalRecord(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $canonical = '{"action":"RevokeKeyThirdParty","revocation-token":"token"}';
        $record = '{"revocation-token":"token", "action":"RevokeKeyThirdParty"}';
        $entry = LogEntry::sign($record, $sk);
        $hash = hash('sha256', $canonical, true);
        $keyHash = hash('sha256', $pk->getBytes(), true);

        $this->assertTrue($pk->verify($entry->signature, $hash));
        $this->assertSame($hash . $entry->signature . $keyHash, $entry->encode());
        $decoded = LogEntry::fromEncoded(Base64UrlSafe::encodeUnpadded($entry->encode()));
        $this->assertEquals($entry, $decoded);
        $this->assertTrue($decoded->verify($pk, $canonical));
        $this->assertFalse($decoded->verify($pk, str_replace('"token"', '"other"', $canonical)));

        $wrongHash = new LogEntry($hash, $entry->signature, str_repeat("\0", 32));
        $this->assertFalse($wrongHash->verifyDirectory($pk));
        $wrongSignature = new LogEntry($hash, $sk->sign('other'), $keyHash);
        $this->assertFalse($wrongSignature->verifyDirectory($pk));
    }

    /**
     * @throws Throwable
     */
    #[TestWith([2483])]
    #[TestWith([2485])]
    public function testDecodeRequiresExactV1Length(int $length): void
    {
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('Expected a 2484-byte v1 log entry');
        LogEntry::decode(str_repeat("\0", $length));
    }

    /**
     * @throws Throwable
     */
    #[TestWith([31, 2420, 32, 'record hash'])]
    #[TestWith([32, 2419, 32, 'directory signature'])]
    #[TestWith([32, 2420, 31, 'directory key hash'])]
    public function testRejectsIncorrectFieldLengths(int $record, int $signature, int $key, string $field): void
    {
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains($field);
        new LogEntry(str_repeat('r', $record), str_repeat('s', $signature), str_repeat('k', $key));
    }

    /**
     * @throws Throwable
     */
    public function testSignRejectsDisallowedDirectoryAlgorithm(): void
    {
        $key = SecretKey::generate(SigningAlgorithm::ED25519);
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('ed25519 is not permitted');
        LogEntry::sign('{"action":"RevokeKeyThirdParty","revocation-token":"token"}', $key);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyDirectoryRejectsDisallowedAlgorithm(): void
    {
        $key = SecretKey::generate(SigningAlgorithm::ED25519)->getPublicKey();
        $entry = LogEntry::decode(str_repeat("\0", 2484));
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('ed25519 is not permitted');
        $entry->verifyDirectory($key);
    }
}
