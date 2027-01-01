<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NotImplementedException,
    ParserException
};
use FediE2EE\PKD\Crypto\Protocol\{
    Actions,
    Actions\AddKey,
    Bundle,
    EncryptedActions\EncryptedAddKey,
    EncryptedActions\EncryptedAddAuxData,
    EncryptedActions\EncryptedBurnDown,
    EncryptedActions\EncryptedFireproof,
    EncryptedActions\EncryptedMoveIdentity,
    EncryptedActions\EncryptedRevokeAuxData,
    EncryptedActions\EncryptedRevokeKey,
    EncryptedActions\EncryptedUndoFireproof,
    Handler,
    ParsedMessage,
    Parser,
    ProtocolPayload,
    SignedMessage
};
use GuzzleHttp\Exception\GuzzleException;
use Mdanter\Ecc\Exception\InsecureCurveException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use FediE2EE\PKD\Crypto\{
    Merkle\Tree,
    PublicKey,
    SecretKey,
    SymmetricKey
};
use ParagonIE\HPKE\{
    Factory,
    HPKEException,
    KEM\PQKEM\Algorithm,
    KEM\PQKEM\DecapsKey
};
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\CoversNamespace;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use SodiumException;
use Throwable;

#[CoversClass(Parser::class)]
#[CoversClass(Handler::class)]
#[CoversNamespace('FediE2EE\PKD\Crypto\Protocol\Actions')]
#[CoversNamespace('FediE2EE\PKD\Crypto\Protocol\EncryptedActions')]
class ParserTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function testParser(): void
    {
        $recent = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $hpke = Factory::mlkem768x25519_hkdf_sha256_chacha20poly1305();
        [$decapsKey, $encapsKey] = $hpke->kem->generateKeys();

        $secretKey = SecretKey::generate();
        $publicKey = $secretKey->getPublicKey();
        $this->assertInstanceOf(PublicKey::class, $publicKey);

        $keyMap = new AttributeKeyMap();
        $keyMap->addRandomKey('actor')->addRandomKey('public-key');

        $addKey = new AddKey(
            'fedie2ee@mastodon.social',
            $publicKey
        );
        $encryptedAddKey = $addKey->encrypt($keyMap, $recent);

        $handler = new Handler();
        $message = $handler->handle($encryptedAddKey, $secretKey, $keyMap, $recent);
        $wrapped = $handler->hpkeEncrypt($message, $encapsKey, $hpke);
        $this->assertIsString($wrapped);
        $this->assertMatchesRegularExpression('#^hpke:[0-9A-Za-z-_]+$#', $wrapped);

        $parser = new Parser();
        $decryptedMessage = $parser->decryptAndParse($wrapped, $decapsKey, $encapsKey, $hpke, $publicKey);
        $this->assertInstanceOf(ParsedMessage::class, $decryptedMessage);
        $this->assertInstanceOf(EncryptedAddKey::class, $decryptedMessage->getMessage());
        $this->assertInstanceOf(AttributeKeyMap::class, $decryptedMessage->getKeyMap());

        $decrypted = $decryptedMessage
            ->getMessage()
            ->decrypt(
                $decryptedMessage->getKeyMap(),
                $recent
            );
        $this->assertInstanceOf(AddKey::class, $decrypted);
        $this->assertSame($addKey->getActor(), $decrypted->getActor());
    }

    /**
     * @throws Throwable
     */
    public function testAdditionalParse(): void
    {
        // Generate a keypair
        $secretKey = SecretKey::generate();
        $publicKey = $secretKey->getPublicKey();

        // Create an inaugural AddKey message
        $message = new AddKey(
            actor: "fedie2ee@mastodon.social",
            publicKey: $publicKey
        );

        // Map attributes to randomly-generated keys:
        $keyMap = (new AttributeKeyMap())
            ->addKey('actor', SymmetricKey::generate())
            ->addKey('public-key', SymmetricKey::generate());

        $merkleRoot = (new Tree([random_bytes(32)]))->getEncodedRoot();

        $handler = new Handler();
        $bundle = $handler->handle($message, $secretKey, $keyMap, $merkleRoot);

        // HPKE encryption
        $hpke = Factory::init('MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305');
        $decapsKey = new DecapsKey(
            Algorithm::XWing,
            random_bytes(32)
        );
        $encapsKey = $decapsKey->getEncapsKey();

        $encrypted = $handler->hpkeEncrypt($bundle, $encapsKey, $hpke);

        $parser = new Parser();
        $parsed = $parser->decryptAndParse($encrypted, $decapsKey, $encapsKey, $hpke, $publicKey);
        $this->assertInstanceOf(ParsedMessage::class, $parsed);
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
     * @throws Throwable
     */
    #[DataProvider("invalidFromFuzzer")]
    public function testInvalidInput(string $input): void
    {
        $this->expectException(BundleException::class);
        Parser::fromJson($input);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws JsonException
     * @throws ParserException
     */
    #[DataProvider("invalidFromFuzzer")]
    public function testInvalidInputForActivityPub(string $input): void
    {
        $this->expectException(BundleException::class);
        (new Parser())->parseUnverifiedForActivityPub($input);
    }

    public static function actionTypeProvider(): array
    {
        return [
            ['AddKey', EncryptedAddKey::class, ['actor', 'public-key']],
            ['AddAuxData', EncryptedAddAuxData::class, ['actor', 'aux-data']],
            ['BurnDown', EncryptedBurnDown::class, ['actor', 'operator']],
            ['Fireproof', EncryptedFireproof::class, ['actor']],
            ['MoveIdentity', EncryptedMoveIdentity::class, ['old-actor', 'new-actor']],
            ['RevokeAuxData', EncryptedRevokeAuxData::class, ['actor', 'aux-data']],
            ['RevokeAuxData', EncryptedRevokeAuxData::class, ['actor']],
            ['RevokeKey', EncryptedRevokeKey::class, ['actor', 'public-key']],
            ['UndoFireproof', EncryptedUndoFireproof::class, ['actor']],
        ];
    }

    /**
     * @throws Throwable
     */
    private static function keys(array $fields, ?AttributeKeyMap $existing = null): AttributeKeyMap
    {
        $keys = new AttributeKeyMap();
        foreach ($fields as $field) {
            $keys->addKey($field, $existing?->getKey($field) ?? SymmetricKey::generate());
        }
        return $keys;
    }

    /**
     * @throws Throwable
     */
    private function assertInvalidInput(callable $call): void
    {
        try {
            $call();
            $this->fail('Expected invalid input to be rejected');
        } catch (CryptoException $e) {
            $this->assertInstanceOf(InputException::class, $e);
        }
    }

    /**
     * @throws Throwable
     */
    #[DataProvider("actionTypeProvider")]
    public function testGetEncryptedMessageForActionType(string $action, string $expectedClass, array $fields): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $root = (new Tree())->getEncodedRoot();
        $actor = 'https://example.com/users/alice';
        $other = 'https://example.com/users/bob';
        $time = new \DateTime('@1700000000');
        $message = match ($action) {
            'AddKey' => new AddKey($actor, $pk, $time),
            'AddAuxData' => new Actions\AddAuxData($actor, 'example', 'data', 'id', $time),
            'BurnDown' => new Actions\BurnDown($actor, $other, $time, otp: '123456'),
            'Fireproof' => new Actions\Fireproof($actor, $time),
            'MoveIdentity' => new Actions\MoveIdentity($actor, $other, $time),
            'RevokeAuxData' => in_array('aux-data', $fields, true)
                ? new Actions\RevokeAuxData($actor, 'example', 'data', time: $time)
                : new Actions\RevokeAuxData($actor, 'example', auxId: 'id', time: $time),
            'RevokeKey' => new Actions\RevokeKey($actor, $pk, $time),
            'UndoFireproof' => new Actions\UndoFireproof($actor, $time),
        };
        $time->modify('+1 day');
        $this->assertSame('1700000000', $message->toArray()['time']);
        $handler = new Handler();
        $bundle = $handler->handle($message, $sk, self::keys($fields), $root);
        $parser = new Parser();
        $encrypted = $parser->getEncryptedMessage($bundle);
        $this->assertInstanceOf($expectedClass, $encrypted);
        $this->assertSame($action, $message->getAction());
        $this->assertSame($action, $encrypted->getAction());
        $this->assertSame($message->toArray(), $message->jsonSerialize());
        $this->assertSame($bundle->getMessage(), $encrypted->jsonSerialize());
        $this->assertSame($encrypted, $encrypted->encrypt($bundle->getSymmetricKeys(), $root));
        $invalidWire = new $expectedClass(['time' => '01'] + $bundle->getMessage());
        $this->assertInvalidInput(fn () => $invalidWire->encrypt($bundle->getSymmetricKeys(), $root));
        $parsed = $parser->parse($bundle->toJson(), $pk);
        $this->assertSame($message->toArray(), $parsed->getMessage()->decrypt($parsed->getKeyMap(), $root)->toArray());
        foreach ($fields as $name) {
            $this->assertNotSame($message->toArray()[$name], $encrypted->toArray()[$name]);
        }
        $this->assertSame($message->toArray()['time'], $encrypted->toArray()['time']);

        $invalid = [[], [...$fields, 'unknown'], [...$fields, 'time']];
        if (count($fields) > 1) {
            foreach ($fields as $field) {
                $invalid[] = array_diff($fields, [$field]);
            }
        }
        if ($action === 'RevokeAuxData' && !in_array('aux-data', $fields, true)) {
            $invalid[] = ['actor', 'aux-data'];
        }
        foreach ($invalid as $names) {
            $keys = self::keys($names, $bundle->getSymmetricKeys());
            $this->assertInvalidInput(fn () => $message->encrypt($keys, $root));
            $this->assertInvalidInput(fn () => $encrypted->encrypt($keys, $root));
            $this->assertInvalidInput(fn () => $handler->handle($message, $sk, $keys, $root));
            $this->assertInvalidInput(fn () => $handler->handle($encrypted, $sk, $keys, $root));
            $this->assertInvalidInput(fn () => $encrypted->decrypt($keys, $root));

            // The map is outside the signed input. Changing it leaves the signature valid.
            $bad = new Bundle($action, $bundle->getMessage(), $root, $bundle->getSignature(), $keys);
            $json = $bad->toJson();
            $this->assertInvalidInput(fn () => $parser->getEncryptedMessage($bad));
            $this->assertInvalidInput(fn () => $parser->parse($json, $pk));
            $this->assertInvalidInput(fn () => $parser->parseUnverified($json));
            $this->assertInvalidInput(fn () => Parser::fromJson($json, $bundle->getSymmetricKeys()));
        }
    }

    /**
     * @throws Throwable
     */
    public function testPlaintextWithValidSignatureIsRejected(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $root = (new Tree())->getEncodedRoot();
        $plain = (new AddKey('https://example.com/alice', $pk))->toArray();
        $signature = $sk->sign(ProtocolPayload::ordinaryInput('AddKey', (object) $plain, $root));
        $encrypted = new EncryptedAddKey($plain);
        foreach ([new AttributeKeyMap(), self::keys(['actor', 'public-key'])] as $keys) {
            $json = (new Bundle('AddKey', $plain, $root, $signature, $keys))->toJson();
            $this->assertInvalidInput(fn () => (new Parser())->parse($json, $pk));
            $this->assertInvalidInput(fn () => (new Handler())->handle($encrypted, $sk, $keys, $root));
        }
    }

    /**
     * @throws Throwable
     */
    public function testInvalidWireTimesAreRejectedBeforeActionConstruction(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $root = (new Tree())->getEncodedRoot();
        $keys = self::keys(['actor', 'public-key']);
        $add = (new AddKey('https://example.com/alice', $pk))->encrypt($keys, $root);
        $checkpoint = new Actions\Checkpoint('a', $root, $pk, 'b', $root);
        $parser = new Parser();
        $invalid = [
            [], ['time' => null], ['time' => 123], ['time' => true], ['time' => []],
            ['time' => 'now'], ['time' => '2026-01-01T00:00:00Z'], ['time' => '1.5'],
            ['time' => '00'], ['time' => '-0'], ['time' => '+1'], ['time' => "1\n"],
            ['time' => '9223372036854775808'], ['time' => '-9223372036854775809'],
        ];
        foreach ([$add, $checkpoint] as $action) {
            $map = $action === $add ? $keys : new AttributeKeyMap();
            $fields = $action->toArray();
            unset($fields['time']);
            foreach ($invalid as $time) {
                $wire = $fields + $time;
                $input = ProtocolPayload::ordinaryInput($action->getAction(), (object) $wire, $root);
                $bundle = new Bundle($action->getAction(), $wire, $root, $sk->sign($input), $map);
                $json = $bundle->toJson();
                $this->assertInvalidInput(fn () => $parser->parse($json, $pk));
                $this->assertInvalidInput(fn () => $parser->parseUnverified($json));
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testCanonicalWireTimeAndReplayIdentifierAreStable(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $root = (new Tree())->getEncodedRoot();
        $parser = new Parser();
        foreach (['-9223372036854775808', '-1', '0', '2147483648', '9223372036854775807'] as $value) {
            $time = Parser::timestamp($value);
            $action = new Actions\Checkpoint('a', $root, $pk, 'b', $root, $time);
            $bundle = (new Handler())->handle($action, $sk, new AttributeKeyMap());
            $json = $bundle->toJson();
            $replay = $bundle->toSignedMessage()->replayIdentifier();
            $this->assertSame($value, $parser->parse($json, $pk)->getMessage()->toArray()['time']);
            $this->assertSame($replay, Parser::fromJson($json)->toSignedMessage()->replayIdentifier());
        }
    }

    /**
     * @throws Throwable
     */
    public function testPlaintextActionsRejectAttributeKeys(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $root = (new Tree())->getEncodedRoot();
        $handler = new Handler();
        $parser = new Parser();
        $keys = self::keys(['actor']);
        $actions = [
            new Actions\Checkpoint('a', $root, $pk, 'b', $root, new \DateTime('@1700000000')),
            Actions\RevokeKeyThirdParty::forSecretKey($sk),
        ];
        foreach ($actions as $action) {
            $this->assertInvalidInput(fn () => $handler->handle($action, $sk, $keys));
            $json = $handler->handle($action, $sk, new AttributeKeyMap())->toJson();
            $this->assertSame($action->toArray(), $parser->parse($json, $pk)->getMessage()->toArray());
            $wire = json_decode($json);
            $wire->{'symmetric-keys'} = (object) ['actor' => Base64UrlSafe::encodeUnpadded(random_bytes(32))];
            $this->assertInvalidInput(fn () => $parser->parse(json_encode($wire, JSON_THROW_ON_ERROR), $pk));
        }
    }

    /**
     * @throws CryptoException
     * @throws RandomException
     */
    public function testGetEncryptedMessageUnknownAction(): void
    {
        $keyMap = new AttributeKeyMap();
        $bundle = new Bundle(
            action: 'UnknownAction',
            message: [],
            recentMerkleRoot: 'pkd-mr-v1:test',
            signature: random_bytes(64),
            symmetricKeys: $keyMap
        );

        $parser = new Parser();
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('Unknown action: UnknownAction');
        $parser->getEncryptedMessage($bundle);
    }

    /**
     * @throws Throwable
     */
    public function testFromJsonRequiresKeysForEncryptedRecords(): void
    {
        $wire = [
            '!pkd-context' => SignedMessage::PKD_CONTEXT,
            'action' => 'Fireproof',
            'message' => ['time' => '0', 'actor' => Base64UrlSafe::encodeUnpadded("\x01" . str_repeat("\0", 96))],
            'recent-merkle-root' => (new Tree())->getEncodedRoot(),
            'signature' => ''
        ];

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Missing Fireproof attribute key actor');
        Parser::fromJson(json_encode($wire, JSON_THROW_ON_ERROR));
    }

    /**
     * @throws Throwable
     */
    public function testGetUnencryptedMessageRejectsKeysOnCheckpoint(): void
    {
        $bundle = new Bundle('Checkpoint', [], '', '', self::keys(['actor']));

        $this->expectException(InputException::class);
        $this->expectExceptionMessageIsOrContains('Unexpected attribute key for Checkpoint');
        (new Parser())->getUnencryptedMessage($bundle);
    }

    /**
     * @throws Throwable
     */
    public function testGetUnencryptedMessageRejectsEncryptedAction(): void
    {
        $bundle = new Bundle('Fireproof', [], '', '', self::keys(['actor']));

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('Unknown action: Fireproof');
        (new Parser())->getUnencryptedMessage($bundle);
    }

    /**
     * @throws Throwable
     */
    public function testGetEncryptedMessageRejectsPlaintextAction(): void
    {
        $bundle = new Bundle('Checkpoint', ['time' => '0'], '', '', new AttributeKeyMap());

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('Unknown action: Checkpoint');
        (new Parser())->getEncryptedMessage($bundle);
    }

    /**
     * @throws Throwable
     */
    public function testParseValidatesThirdPartyRevocationToken(): void
    {
        $json = '{"action":"RevokeKeyThirdParty","revocation-token":"AA"}';
        $parser = new Parser();
        $token = $parser->parseUnverified($json)->getMessage();
        $this->assertSame(['revocation-token' => 'AA'], $token->toArray());
        $this->assertSame('AA', $token->getRevocationToken());

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('Invalid token length');
        $parser->parse($json);
    }

    /**
     * @throws Throwable
     */
    public function testParseRejectsWrongVerificationKey(): void
    {
        $sk = SecretKey::generate();
        $action = new Actions\Fireproof('https://example.com/users/alice');
        $bundle = (new Handler())->handle($action, $sk, self::keys(['actor']), (new Tree())->getEncodedRoot());
        $wrongKey = SecretKey::generate()->getPublicKey();

        $this->expectException(ParserException::class);
        $this->expectExceptionMessageIsOrContains('Signature verification failed');
        (new Parser())->parse($bundle->toJson(), $wrongKey);
    }
}
