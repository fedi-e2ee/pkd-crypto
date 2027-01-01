<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\Enums\SigningAlgorithm;
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException
};
use FediE2EE\PKD\Crypto\Protocol\{
    ProtocolPayload,
    SignedMessage
};
use FediE2EE\PKD\Crypto\SecretKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider,
    TestWith
};
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(ProtocolPayload::class)]
class ProtocolPayloadTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function testOrdinaryInputIncludesRootExceptForCheckpoints(): void
    {
        $message = (object) ['time' => '12', 'actor' => 'alice'];
        $pieces = [
            '!pkd-context', SignedMessage::PKD_CONTEXT,
            'action', 'Fireproof',
            'message', '{"actor":"alice","time":"12"}',
            'recent-merkle-root', 'root'
        ];
        $this->assertSame(
            ProtocolPayload::preAuthEncode($pieces),
            ProtocolPayload::ordinaryInput('Fireproof', $message, 'root')
        );
        $this->assertSame(
            ProtocolPayload::preAuthEncode([
                '!pkd-context', SignedMessage::PKD_CONTEXT,
                'action', 'Checkpoint',
                'message', '{"time":"12"}'
            ]),
            ProtocolPayload::ordinaryInput('Checkpoint', (object) ['time' => '12'], 'ignored')
        );
    }

    public static function separateFormats(): array
    {
        return [['RevokeKeyThirdParty'], ['TOTP-Enroll']];
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('separateFormats')]
    public function testOrdinaryInputRejectsSeparateSignatureFormats(string $action): void
    {
        $this->expectException(BundleException::class);
        $this->expectExceptionMessageIsOrContains('Action has a separate signature format');
        ProtocolPayload::ordinaryInput($action, (object) [], '');
    }

    /**
     * @throws Throwable
     */
    public function testCanonicalRecordRetainsOnlyCommittedFields(): void
    {
        $record = [
            'signature' => 'sig',
            'action' => 'Fireproof',
            'message' => ['time' => '12', 'extension' => [1, 2]],
            '!pkd-context' => SignedMessage::PKD_CONTEXT,
            'recent-merkle-root' => 'root',
            'symmetric-keys' => ['actor' => 'key'],
            'otp' => '123456'
        ];
        $this->assertSame(
            '{"!pkd-context":"' . SignedMessage::PKD_CONTEXT . '","action":"Fireproof",'
            . '"message":{"extension":[1,2],"time":"12"},"recent-merkle-root":"root","signature":"sig"}',
            ProtocolPayload::canonicalRecord(json_encode($record, JSON_THROW_ON_ERROR))
        );
        $this->assertSame(
            '{"action":"RevokeKeyThirdParty","revocation-token":"token"}',
            ProtocolPayload::canonicalRecord('{"revocation-token":"token","action":"RevokeKeyThirdParty","otp":"123"}')
        );
    }

    public static function invalidRecords(): array
    {
        return [
            'missing action' => ['{}', InputException::class, 'All expected keys'],
            'missing token' => ['{"action":"RevokeKeyThirdParty"}', InputException::class, 'All expected keys'],
            'non-string token' => [
                '{"action":"RevokeKeyThirdParty","revocation-token":123}',
                BundleException::class,
                'Expected string field revocation-token'
            ],
        ];
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('invalidRecords')]
    public function testCanonicalRecordRejectsInvalidFields(string $json, string $exception, string $reason): void
    {
        $this->expectException($exception);
        $this->expectExceptionMessageIsOrContains($reason);
        ProtocolPayload::canonicalRecord($json);
    }

    /**
     * @throws Throwable
     */
    #[TestWith(['TOTP-Enroll', 'enrollment', 'fedi-e2ee:v1/api/totp/enroll'])]
    #[TestWith(['TOTP-Disenroll', 'disenrollment', 'fedi-e2ee:v1/api/totp/disenroll'])]
    #[TestWith(['TOTP-Rotate', 'rotation', 'fedi-e2ee:v1/api/totp/rotate'])]
    public function testTotpInputUsesOperationSpecificFields(string $action, string $field, string $context): void
    {
        $request = (object) [
            '!pkd-context' => $context,
            'action' => $action,
            $field => (object) ['time' => '12', 'actor-id' => 'alice'],
        ];
        $this->assertSame(
            ProtocolPayload::preAuthEncode([
                '!pkd-context', $context,
                'action', $action,
                $field, '{"actor-id":"alice","time":"12"}'
            ]),
            ProtocolPayload::totpInput($request)
        );
    }

    /**
     * @throws Throwable
     */
    public function testVerifyTotpRequiresASignatureOverThePayload(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $request = (object) [
            '!pkd-context' => 'fedi-e2ee:v1/api/totp/enroll',
            'action' => 'TOTP-Enroll',
            'enrollment' => (object) ['actor-id' => 'alice']
        ];
        $this->assertFalse(ProtocolPayload::verifyTotp(json_encode($request, JSON_THROW_ON_ERROR), $pk));

        $request->signature = Base64UrlSafe::encodeUnpadded($sk->sign(ProtocolPayload::totpInput($request)));
        $this->assertTrue(ProtocolPayload::verifyTotp(json_encode($request, JSON_THROW_ON_ERROR), $pk));
        $request->enrollment->{'actor-id'} = 'bob';
        $this->assertFalse(ProtocolPayload::verifyTotp(json_encode($request, JSON_THROW_ON_ERROR), $pk));
    }

    /**
     * @throws Throwable
     */
    #[TestWith(['action', 'TOTP-Unknown', 'Unknown TOTP operation'])]
    #[TestWith(['!pkd-context', 'fedi-e2ee:v1/api/totp/rotate', 'Invalid TOTP context'])]
    #[TestWith(['enrollment', [], 'Expected a JSON object'])]
    public function testTotpInputRejectsMismatchedFields(string $field, mixed $value, string $reason): void
    {
        $request = (object) [
            '!pkd-context' => 'fedi-e2ee:v1/api/totp/enroll',
            'action' => 'TOTP-Enroll',
            'enrollment' => (object) ['actor-id' => 'alice']
        ];
        $request->$field = $value;

        $this->expectException(BundleException::class);
        $this->expectExceptionMessageIsOrContains($reason);
        ProtocolPayload::totpInput($request);
    }

    public function testVerifyTotpRejectsDisallowedOperatorAlgorithm(): void
    {
        $key = SecretKey::generate(SigningAlgorithm::ED25519)->getPublicKey();
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessageIsOrContains('ed25519 is not permitted');
        ProtocolPayload::verifyTotp('{}', $key);
    }
}
