<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\JsonException;
use FediE2EE\PKD\Crypto\Protocol\HistoricalRecord;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(HistoricalRecord::class)]
class HistoricalRecordTest extends TestCase
{
    public function testHappyPath(): void
    {
        $record = '{"action":"RevokeKeyThirdParty","revocation-token":"example"}';
        $signature = str_repeat("\1", 2420);
        $hash = hash('sha256', 'test key', true);
        $hr = HistoricalRecord::fromArray([
            'encrypted-message' => $record,
            'dir-publickeyhash' => \ParagonIE\ConstantTime\Base64UrlSafe::encodeUnpadded($hash),
            'dir-signature' => \ParagonIE\ConstantTime\Base64UrlSafe::encodeUnpadded($signature),
        ]);
        $this->assertSame(hash('sha256', $record, true) . $signature . $hash, $hr->serializeForMerkle());
    }

    public function testMissingMessage(): void
    {
        $this->expectExceptionMessage('Missing "encrypted-message" key');
        $this->expectException(JsonException::class);
        HistoricalRecord::fromArray([
            'dir-publickeyhash' => hash('sha256', 'uwu'),
            'dir-signature' => hash('sha512', 'OwO'),
        ]);
    }

    public function testMissingPKHash(): void
    {
        $this->expectExceptionMessage('Missing "dir-publickeyhash" key');
        $this->expectException(JsonException::class);
        HistoricalRecord::fromArray([
            'encrypted-message' => 'dholes are majestic',
            'dir-signature' => hash('sha512', 'OwO'),
        ]);
    }

    public function testMissingSignature(): void
    {
        $this->expectExceptionMessage('Missing "dir-signature" key');
        $this->expectException(JsonException::class);
        HistoricalRecord::fromArray([
            'encrypted-message' => 'dholes are majestic',
            'dir-publickeyhash' => hash('sha256', 'uwu'),
        ]);
    }
}
