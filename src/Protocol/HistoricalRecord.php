<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    JsonException
};
use FediE2EE\PKD\Crypto\UtilTrait;
use ParagonIE\ConstantTime\Base64UrlSafe;
use SodiumException;
use function array_key_exists, hash, sodium_hex2bin;

/**
 * This class abstracts a historical record returned by a PKD instance.
 */
class HistoricalRecord
{
    use UtilTrait;

    public function __construct(
        public readonly string $encryptedMessage,
        public readonly string $pkHash,
        public readonly string $signature
    ) {}

    /**
     * @throws CryptoException
     * @throws JsonException
     * @throws SodiumException
     */
    public static function fromArray(array $data): self
    {
        foreach (['encrypted-message', 'dir-publickeyhash', 'dir-signature'] as $field) {
            if (!array_key_exists($field, $data)) {
                throw new JsonException("Missing \"$field\" key");
            }
            if (!is_string($data[$field])) {
                throw new JsonException("Expected a string for $field");
            }
        }
        $record = new self(
            $data['encrypted-message'],
            bin2hex(Base64UrlSafe::decodeNoPadding($data['dir-publickeyhash'])),
            $data['dir-signature'],
        );
        $bytes = $record->serializeForMerkle();
        if (array_key_exists('entry', $data)) {
            if (!is_string($data['entry'])) {
                throw new JsonException('Expected a string for entry');
            }
            $entry = LogEntry::fromEncoded($data['entry']);
            if (!hash_equals($bytes, $entry->encode())) {
                throw new JsonException('Entry disagrees with historical record');
            }
        }
        return $record;
    }

    /**
     * @throws CryptoException
     * @throws SodiumException
     */
    public function serializeForMerkle(): string
    {
        return (new LogEntry(
            LogEntry::recordHash($this->encryptedMessage),
            Base64UrlSafe::decodeNoPadding($this->signature),
            sodium_hex2bin($this->pkHash)
        ))->encode();
    }
}
