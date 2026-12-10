<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\UtilTrait;
use FediE2EE\PKD\Crypto\PublicKey;
use JsonException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use SodiumException;
use stdClass;

final class ProtocolPayload
{
    use UtilTrait;

    /**
     * @throws BundleException
     */
    public static function ordinaryInput(string $action, stdClass $message, string $recentRoot): string
    {
        if ($action === 'RevokeKeyThirdParty' || str_starts_with($action, 'TOTP-')) {
            throw new BundleException('Action has a separate signature format');
        }
        $pieces = [
            '!pkd-context',
            SignedMessage::PKD_CONTEXT,
            'action',
            $action,
            'message',
            CanonicalJson::encode($message)
        ];
        if ($action !== 'Checkpoint') {
            $pieces[] = 'recent-merkle-root';
            $pieces[] = $recentRoot;
        }
        return self::preAuthEncode($pieces);
    }

    /**
     * @throws BundleException
     * @throws JsonException
     */
    public static function totpInput(stdClass $request): string
    {
        $fields = (array) $request;
        $action = $fields['action'] ?? null;
        if (!is_string($action)) {
            throw new BundleException('Unknown TOTP operation');
        }
        [$payloadField, $expectedContext] = match ($action) {
            'TOTP-Enroll' => ['enrollment', 'fedi-e2ee:v1/api/totp/enroll'],
            'TOTP-Disenroll' => ['disenrollment', 'fedi-e2ee:v1/api/totp/disenroll'],
            'TOTP-Rotate' => ['rotation', 'fedi-e2ee:v1/api/totp/rotate'],
            default => throw new BundleException('Unknown TOTP operation'),
        };
        $context = $fields['!pkd-context'] ?? null;
        if ($context !== $expectedContext) {
            throw new BundleException('Invalid TOTP context');
        }

        $payload = $fields[$payloadField] ?? null;
        if (!$payload instanceof stdClass) {
            throw new BundleException("Expected a JSON object in the $payloadField field");
        }
        if (!is_string($payload->{'actor-id'} ?? null)) {
            throw new BundleException('TOTP operation requires an actor-id');
        }

        return self::preAuthEncode([
            '!pkd-context', $context,
            'action', $action,
            $payloadField, CanonicalJson::encode($payload),
        ]);
    }

    /**
     * @throws BundleException
     * @throws CryptoException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public static function verifyTotp(string $json, PublicKey $key): bool
    {
        self::assertKeyIsAllowed($key);
        $request = CanonicalJson::object($json);
        $signature = $request->signature ?? null;
        if (!is_string($signature)) {
            return false;
        }
        return $key->verify(Base64UrlSafe::decodeNoPadding($signature), self::totpInput($request));
    }

    /**
     * @throws BundleException
     * @throws InputException
     */
    public static function canonicalRecord(string $json): string
    {
        $data = (array) CanonicalJson::object($json);
        self::assertAllArrayKeysExist($data, 'action');
        if ($data['action'] === 'RevokeKeyThirdParty') {
            $fields = ['action', 'revocation-token'];
        } else {
            $fields = ['!pkd-context', 'action', 'message', 'signature'];
            $context = $data['!pkd-context'] ?? null;
            if ($context !== SignedMessage::PKD_CONTEXT) {
                throw new BundleException('Invalid protocol context');
            }
            $message = $data['message'] ?? null;
            if (!$message instanceof stdClass) {
                throw new BundleException('Expected a JSON object in the message field');
            }
            if ($data['action'] !== 'Checkpoint') {
                $fields[] = 'recent-merkle-root';
            }
        }
        self::assertAllArrayKeysExist($data, ...$fields);
        foreach ($fields as $field) {
            if ($field !== 'message' && !is_string($data[$field])) {
                throw new BundleException('Expected string field ' . $field);
            }
        }
        return CanonicalJson::encode(array_intersect_key($data, array_flip($fields)));
    }
}
