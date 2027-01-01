<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    InputException
};
use FediE2EE\PKD\Crypto\Protocol\ActionSchema;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider
};
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(ActionSchema::class)]
class ActionSchemaTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function testRevokeAuxDataRequiresAKeyOnlyWhenTheFieldIsPresent(): void
    {
        $keys = (new AttributeKeyMap())->addRandomKey('actor');
        ActionSchema::validateKeys('RevokeAuxData', ['aux-id' => 'id'], $keys);

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Missing RevokeAuxData attribute key aux-data');
        ActionSchema::validateKeys('RevokeAuxData', ['aux-data' => 'data'], $keys);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeByIdRejectsAnUnusedDataKey(): void
    {
        $keys = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('aux-data');

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Unexpected attribute key for RevokeAuxData');
        ActionSchema::validateKeys('RevokeAuxData', ['aux-id' => 'id'], $keys);
    }

    /**
     * @throws Throwable
     */
    public function testOnlyThirdPartyRevocationCanOmitTime(): void
    {
        ActionSchema::validateWire('RevokeKeyThirdParty', []);

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Expected a string field for time');
        ActionSchema::validateWire('Checkpoint', []);
    }

    public static function invalidWireFields(): array
    {
        return [
            'time' => [['time' => '01'], 'Invalid timestamp'],
            'encoding' => [['time' => '0', 'actor' => '!'], 'Invalid encrypted field actor'],
            'padding' => [['time' => '0', 'actor' => 'AQ=='], 'Invalid encrypted field actor'],
            'length' => [['time' => '0', 'actor' => 'AQ'], 'Truncated encrypted attribute'],
            'version' => [
                ['time' => '0', 'actor' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 97))],
                'Invalid version'
            ]
        ];
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('invalidWireFields')]
    public function testValidateWireRejectsMalformedFields(array $message, string $reason): void
    {
        $this->expectException(CryptoException::class);
        $this->expectExceptionCode(0);
        $this->expectExceptionMessageIsOrContains($reason);
        ActionSchema::validateWire('Fireproof', $message);
    }
}
