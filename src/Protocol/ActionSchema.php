<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\{
    AttributeKeyMap,
    Version1
};
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    InputException
};
use FediE2EE\PKD\Crypto\UtilTrait;
use InvalidArgumentException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use RangeException;
use function array_diff, array_key_exists;

/** @internal */
final class ActionSchema
{
    use UtilTrait;

    private const ENCRYPTED_FIELDS = [
        'AddKey' => ['actor', 'public-key'],
        'RevokeKey' => ['actor', 'public-key'],
        'AddAuxData' => ['actor', 'aux-data'],
        'RevokeAuxData' => ['actor'],
        'MoveIdentity' => ['old-actor', 'new-actor'],
        'BurnDown' => ['actor', 'operator'],
        'Fireproof' => ['actor'],
        'UndoFireproof' => ['actor'],
        'Checkpoint' => [],
        'RevokeKeyThirdParty' => [],
    ];

    public static function supports(string $action): bool
    {
        return isset(self::ENCRYPTED_FIELDS[$action]);
    }

    /**
     * @return list<string>
     *
     * @throws InputException
     */
    private static function encryptedFields(string $action, array $message): array
    {
        $fields = self::ENCRYPTED_FIELDS[$action] ?? throw new InputException('Unknown action: ' . $action);
        if ($action === 'RevokeAuxData' && array_key_exists('aux-data', $message)) {
            $fields[] = 'aux-data';
        }
        return $fields;
    }

    /**
     * @throws InputException
     */
    public static function validateKeys(string $action, array $message, AttributeKeyMap $keys): void
    {
        $fields = self::encryptedFields($action, $message);
        foreach ($fields as $field) {
            if (!$keys->hasKey($field)) {
                throw new InputException("Missing $action attribute key $field");
            }
        }
        if (array_diff($keys->getAttributes(), $fields)) {
            throw new InputException("Unexpected attribute key for $action");
        }
    }

    /**
     * @throws CryptoException
     * @throws InputException
     */
    public static function validateWire(string $action, array $message): void
    {
        $fields = self::encryptedFields($action, $message);
        if ($action !== 'RevokeKeyThirdParty') {
            Parser::timestamp(self::stringField($message, 'time'));
        }
        foreach ($fields as $field) {
            $value = self::stringField($message, $field);
            try {
                $ciphertext = Base64UrlSafe::decodeNoPadding($value);
            } catch (InvalidArgumentException|RangeException $e) {
                throw new InputException("Invalid encrypted field $field", 0, $e);
            }
            Version1::assertCiphertextFormat($ciphertext);
        }
    }
}
