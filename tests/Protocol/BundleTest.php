<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use Exception;
use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Protocol\{
    Actions\AddKey,
    Actions\BurnDown,
    Bundle,
    Handler,
    Parser,
    SignedMessage
};
use FediE2EE\PKD\Crypto\SecretKey;
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider,
    TestWith
};
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use SodiumException;
use Throwable;

#[CoversClass(Bundle::class)]
class BundleTest extends TestCase
{
    /**
     * @throws CryptoException
     * @throws GuzzleException
     * @throws NotImplementedException
     * @throws RandomException
     * @throws SodiumException
     * @throws Exception
     */
    public function testToSignedMessage(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $this->assertIsString($addKey->toString());
        $keyMap = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('public-key');
        $addKey = $addKey->encrypt($keyMap, $recent);
        $signed = new SignedMessage($addKey, $recent);
        $signature = $signed->sign($sk);

        $bundle = new Bundle(
            $addKey->getAction(),
            $addKey->jsonSerialize(),
            $recent,
            Base64UrlSafe::decodeNoPadding($signature),
            $keyMap
        );

        $signedFromBundle = $bundle->toSignedMessage();
        $this->assertTrue($signedFromBundle->verify($pk));
    }

    /**
     * @throws SodiumException
     */
    public static function invalidFromFuzzer(): array
    {
        return [
            [sodium_hex2bin('18181818182d2d302d2d2d2d2d2d7e50f3')],
            [sodium_hex2bin('402f2f2f2f2f2f2f2f2f2f2f2f2f30')],
        ];
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    #[DataProvider("invalidFromFuzzer")]
    public function testInvalidInput(string $input): void
    {
        $this->expectException(BundleException::class);
        Bundle::fromJson($input);
    }

    /**
     * @throws CryptoException
     * @throws GuzzleException
     * @throws JsonException
     * @throws NotImplementedException
     * @throws RandomException
     * @throws SodiumException
     * @throws Exception
     */
    public function testToJsonContainsPkdContext(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $keyMap = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('public-key');
        $addKey = $addKey->encrypt($keyMap, $recent);
        $signed = new SignedMessage($addKey, $recent);
        $signature = $signed->sign($sk);

        $bundle = new Bundle(
            $addKey->getAction(),
            $addKey->jsonSerialize(),
            $recent,
            Base64UrlSafe::decodeNoPadding($signature),
            $keyMap
        );

        $json = $bundle->toJson();
        $this->assertIsString($json);

        $decoded = json_decode($json, true);
        $this->assertIsArray($decoded);

        // Verify !pkd-context is present and has correct value
        $this->assertArrayHasKey('!pkd-context', $decoded);
        $this->assertSame(SignedMessage::PKD_CONTEXT, $decoded['!pkd-context']);

        // Verify all required keys exist with correct association
        $this->assertArrayHasKey('action', $decoded);
        $this->assertSame('AddKey', $decoded['action']);

        $this->assertArrayHasKey('message', $decoded);
        $this->assertIsArray($decoded['message']);

        $this->assertArrayHasKey('recent-merkle-root', $decoded);
        $this->assertIsString($decoded['recent-merkle-root']);

        $this->assertArrayHasKey('signature', $decoded);
        $this->assertIsString($decoded['signature']);

        $this->assertArrayHasKey('symmetric-keys', $decoded);
        $this->assertIsArray($decoded['symmetric-keys']);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NotImplementedException
     * @throws RandomException
     * @throws SodiumException
     * @throws Exception
     */
    public function testJsonRoundTrip(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $keyMap = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('public-key');
        $addKey = $addKey->encrypt($keyMap, $recent);
        $signed = new SignedMessage($addKey, $recent);
        $signature = $signed->sign($sk);

        $bundle = new Bundle(
            $addKey->getAction(),
            $addKey->jsonSerialize(),
            $recent,
            Base64UrlSafe::decodeNoPadding($signature),
            $keyMap
        );

        // Round-trip through JSON
        $json = $bundle->toJson();
        $restored = Bundle::fromJson($json);

        $this->assertSame($bundle->getAction(), $restored->getAction());
        $this->assertSame($bundle->getSignature(), $restored->getSignature());
        $this->assertSame($bundle->getRecentMerkleRoot(), $restored->getRecentMerkleRoot());
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonMissingSymmetricKeys(): void
    {
        $json = json_encode([
            'action' => 'AddKey',
            'message' => ['actor' => 'test', 'public-key' => 'test'],
            'recent-merkle-root' => 'pkd-mr-v1:test',
            'signature' => 'test',
        ]);

        $this->expectException(InputException::class);
        Bundle::fromJson($json);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonRejectsNonStringAction(): void
    {
        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Expected a string action');
        Bundle::fromJson('{"action":42}');
    }

    public function testFromJsonMissingAction(): void
    {
        $json = json_encode([
            'symmetric-keys' => [],
            'message' => ['actor' => 'test', 'public-key' => 'test'],
            'recent-merkle-root' => 'pkd-mr-v1:test',
            'signature' => 'test',
        ]);

        $this->expectException(InputException::class);
        Bundle::fromJson($json);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonMissingMessage(): void
    {
        $json = json_encode([
            'symmetric-keys' => [],
            'action' => 'AddKey',
            'recent-merkle-root' => 'pkd-mr-v1:test',
            'signature' => 'test',
        ]);

        $this->expectException(InputException::class);
        Bundle::fromJson($json);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonMissingMerkleRoot(): void
    {
        $json = json_encode([
            '!pkd-context' => SignedMessage::PKD_CONTEXT,
            'action' => 'AddKey',
            'message' => ['actor' => 'test', 'public-key' => 'test'],
            'signature' => 'test',
        ]);

        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Expected a string field for recent-merkle-root');
        Bundle::fromJson($json);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonInvalidJson(): void
    {
        $this->expectException(BundleException::class);
        Bundle::fromJson('not valid json');
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonEmptyString(): void
    {
        $this->expectException(BundleException::class);
        $this->expectExceptionMessage('Empty JSON string');
        Bundle::fromJson('');
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonInvalidJsonContainsErrorMessage(): void
    {
        try {
            Bundle::fromJson('{invalid json}');
            $this->fail('Expected BundleException was not thrown');
        } catch (BundleException $e) {
            // Verify the message contains both the prefix and the JSON error
            $this->assertStringContainsString('Invalid JSON string:', $e->getMessage());
            // The json_last_error_msg() should also be included
            $this->assertMatchesRegularExpression('/Invalid JSON string:.*/', $e->getMessage());
        }
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonNotObject(): void
    {
        $this->expectException(BundleException::class);
        Bundle::fromJson('"just a string"');
    }

    /**
     * @throws CryptoException
     * @throws GuzzleException
     * @throws JsonException
     * @throws NotImplementedException
     * @throws RandomException
     * @throws SodiumException
     * @throws Exception
     */
    public function testToString(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));

        $addKey = new AddKey('https://example.com/@alice', $pk);
        $keyMap = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('public-key');
        $addKey = $addKey->encrypt($keyMap, $recent);
        $signed = new SignedMessage($addKey, $recent);
        $signature = $signed->sign($sk);

        $bundle = new Bundle(
            $addKey->getAction(),
            $addKey->jsonSerialize(),
            $recent,
            Base64UrlSafe::decodeNoPadding($signature),
            $keyMap
        );

        // toString and __toString should return the same as toJson
        $this->assertSame($bundle->toJson(), $bundle->toString());
        $this->assertSame($bundle->toJson(), (string) $bundle);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NotImplementedException
     * @throws RandomException
     * @throws SodiumException
     * @throws Exception
     */
    public function testWithKeyMap(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $keyMap = (new AttributeKeyMap())
            ->addRandomKey('actor')
            ->addRandomKey('public-key');
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $addKey = new AddKey('https://example.com/@alice', $pk);
        $handler = new Handler();
        $bundle = $handler->handle($addKey, $sk, $keyMap, $recent);
        $toJson = $bundle->toJson();

        $override = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('public-key');
        $this->assertSame($override, Bundle::fromJson($toJson, $override)->getSymmetricKeys());

        $decoded = json_decode($toJson, true);
        $this->assertArrayHasKey('symmetric-keys', $decoded);
        unset($decoded['symmetric-keys']);

        $pass1 = Bundle::fromJson($toJson)->toJson();
        $pass2 = Bundle::fromJson(json_encode($decoded), $keyMap)->toJson();
        $this->assertSame($pass1, $pass2);

        $record = json_encode($decoded, JSON_THROW_ON_ERROR);
        $historical = Bundle::fromJson($record);
        $this->assertTrue($historical->getSymmetricKeys()->isEmpty());
        $this->assertTrue($historical->toSignedMessage()->verify($pk));
        $this->assertArrayNotHasKey('symmetric-keys', json_decode($historical->toJson(), true));

        $this->expectException(InputException::class);
        (new Parser())->parse($record, $pk);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws InputException
     * @throws JsonException
     * @throws RandomException
     * @throws Exception
     */
    public function testBurnDownOtpRoundTrip(): void
    {
        $otp = Base64UrlSafe::encodeUnpadded(random_bytes(16));
        $keys = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('operator');
        $message = new BurnDown('https://example.com/users/a', 'https://example.com/users/b', otp: $otp);
        $original = (new Handler())->handle($message, SecretKey::generate(), $keys, 'pkd-mr-v1:test');
        $bundle = Bundle::fromJson($original->toJson());
        $this->assertSame('BurnDown', $bundle->getAction());
        $this->assertSame($otp, $bundle->getOtp());

        // Round-trip: toJson must include 'otp' key
        $output = json_decode($bundle->toJson(), true);
        $this->assertArrayHasKey('otp', $output);
        $this->assertSame($otp, $output['otp']);

        // Keys must be sorted (otp before recent-merkle-root)
        $keys = array_keys($output);
        $sortedKeys = $keys;
        sort($sortedKeys);
        $this->assertSame($sortedKeys, $keys, 'JSON keys must be sorted');
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws InputException
     * @throws RandomException
     * @throws Exception
     */
    public function testNonBurnDownIgnoresOtp(): void
    {
        $sk = SecretKey::generate();
        $keys = (new AttributeKeyMap())->addRandomKey('actor')->addRandomKey('public-key');
        $message = new AddKey('https://example.com/users/a', $sk->getPublicKey());
        $original = (new Handler())->handle($message, $sk, $keys, 'pkd-mr-v1:test');
        $wire = json_decode($original->toJson());
        $wire->otp = 'should-be-ignored';
        $bundle = Bundle::fromJson(json_encode($wire, JSON_THROW_ON_ERROR));
        $this->assertSame('AddKey', $bundle->getAction());
        $this->assertNull($bundle->getOtp());
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonWithKeyMapMissingAction(): void
    {
        $keyMap = new AttributeKeyMap();
        $json = json_encode([
            // Missing 'action' key
            'message' => ['actor' => 'test', 'public-key' => 'test'],
            'recent-merkle-root' => 'pkd-mr-v1:test',
            'signature' => Base64UrlSafe::encodeUnpadded('test'),
        ]);

        $this->expectException(InputException::class);
        Bundle::fromJson($json, $keyMap);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonWithKeyMapMissingMessage(): void
    {
        $keyMap = new AttributeKeyMap();
        $json = json_encode([
            'action' => 'AddKey',
            // Missing 'message' key
            'recent-merkle-root' => 'pkd-mr-v1:test',
            'signature' => Base64UrlSafe::encodeUnpadded('test'),
        ]);

        $this->expectException(InputException::class);
        Bundle::fromJson($json, $keyMap);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws Exception
     */
    public function testFromJsonWithKeyMapMissingMerkleRoot(): void
    {
        $keyMap = new AttributeKeyMap();
        $json = json_encode([
            'action' => 'AddKey',
            'message' => ['actor' => 'test', 'public-key' => 'test'],
            'signature' => Base64UrlSafe::encodeUnpadded('test'),
            // Missing 'recent-merkle-root' key
        ]);

        $this->expectException(InputException::class);
        Bundle::fromJson($json, $keyMap);
    }

    /**
     * @throws Throwable
     */
    public function testCheckpointPreservesAnExplicitEmptyKeyObjectAndOmitsTheRoot(): void
    {
        $bundle = new Bundle('Checkpoint', ['time' => '0'], '', '', new AttributeKeyMap());
        $json = $bundle->toJson();
        $wire = json_decode($json, flags: JSON_THROW_ON_ERROR);
        $this->assertEquals((object) [], $wire->{'symmetric-keys'});
        $this->assertObjectNotHasProperty('recent-merkle-root', $wire);
        $this->assertSame($json, Bundle::fromJson($json)->toJson());

        $wire->{'recent-merkle-root'} = 'provided';
        $parsed = Bundle::fromJson(json_encode($wire, JSON_THROW_ON_ERROR));
        $this->assertSame('provided', $parsed->getRecentMerkleRoot());
        $this->assertSame($json, $parsed->toJson());
    }

    #[TestWith([false])]
    #[TestWith([true])]
    /**
     * @throws Throwable
     */
    public function testFromJsonRejectsExplicitEmptyKeysEvenWithAnExternalMap(bool $useExternal): void
    {
        $keys = $useExternal
            ? (new AttributeKeyMap())->addRandomKey('actor')
            : null;
        $message = [
            'time' => '0',
            'actor' => Base64UrlSafe::encodeUnpadded("\x01" . str_repeat("\0", 96))
        ];
        $bundle = new Bundle(
            'Fireproof',
            $message,
            'root',
            '',
            new AttributeKeyMap()
        );

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Missing Fireproof attribute key actor');
        Bundle::fromJson($bundle->toJson(), $keys);
    }

    /**
     * @throws Throwable
     */
    public function testFromJsonValidatesCiphertextWithoutKeys(): void
    {
        $record = [
            '!pkd-context' => SignedMessage::PKD_CONTEXT,
            'action' => 'Fireproof',
            'message' => ['time' => '0', 'actor' => 'AQ'],
            'recent-merkle-root' => 'root',
            'signature' => ''
        ];

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('Truncated encrypted attribute');
        Bundle::fromJson(json_encode($record, JSON_THROW_ON_ERROR));
    }

    /**
     * @throws Throwable
     */
    public function testUnknownActionKeepsExternalKeysUntilParsing(): void
    {
        $keys = (new AttributeKeyMap())->addRandomKey('actor');
        $bundle = new Bundle('Extension', [], 'root', '', new AttributeKeyMap());
        $wire = $bundle->toJson();
        $this->assertEquals((object) [], json_decode($wire, flags: JSON_THROW_ON_ERROR)->message);
        $decoded = Bundle::fromJson($wire, $keys);
        $this->assertSame('Extension', $decoded->getAction());
        $this->assertSame($keys, $decoded->getSymmetricKeys());

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Unknown action: Extension');
        Parser::fromJson($wire, $keys);
    }

    /**
     * @throws Throwable
     */
    public function testEmbeddedKeysRetainTheirExactJsonNames(): void
    {
        // PHP object iteration can strip a NUL-delimited prefix from a property name.
        $name = "\0extension\0actor";
        $wire = [
            '!pkd-context' => SignedMessage::PKD_CONTEXT,
            'action' => 'Extension',
            'message' => ['time' => '0'],
            'recent-merkle-root' => 'root',
            'signature' => '',
            'symmetric-keys' => [$name => Base64UrlSafe::encodeUnpadded(str_repeat('a', 32))],
        ];

        $bundle = Bundle::fromJson(json_encode($wire, JSON_THROW_ON_ERROR));
        $this->assertSame([$name], $bundle->getSymmetricKeys()->getAttributes());
    }
}
