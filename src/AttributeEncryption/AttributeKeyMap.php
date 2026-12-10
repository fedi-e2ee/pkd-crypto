<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\AttributeEncryption;

use FediE2EE\PKD\Crypto\Enums\ProtocolVersion;
use FediE2EE\PKD\Crypto\Exceptions\InputException;
use FediE2EE\PKD\Crypto\SymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use function array_key_exists, array_keys, count;

class AttributeKeyMap
{
    /** @var array<string, SymmetricKey> */
    private array $keys = [];
    private ProtocolVersion $version;

    public function __construct(?ProtocolVersion $version = null)
    {
        if (is_null($version)) {
            $version = ProtocolVersion::default();
        }
        $this->version = $version;
    }

    public function addKey(string $attribute, SymmetricKey $key): self
    {
        $this->keys[$attribute] = $key;
        return $this;
    }

    public function addRandomKey(string $attribute): self
    {
        $this->keys[$attribute] = SymmetricKey::generate();
        return $this;
    }

    public function getKey(string $attribute): ?SymmetricKey
    {
        return $this->keys[$attribute] ?? null;
    }

    /** @return list<string> */
    public function getAttributes(): array
    {
        return array_map('strval', array_keys($this->keys));
    }

    /**
     * Decrypt keyed attributes and extract the string fields consumed by an action.
     * @param list<string> $required
     * @param list<string> $optional
     * @return array<string, string>
     */
    public function decryptFields(
        array $attributes,
        string $recentMerkleRoot,
        array $required,
        array $optional = [],
    ): array {
        $cipher = $this->getVersion()->getAttributeEncryption();
        foreach ($attributes as $name => $value) {
            $key = $this->getKey((string) $name);
            if ($key === null) {
                continue;
            }
            if (!is_string($value)) {
                throw new InputException("Expected a string ciphertext for $name");
            }
            $attributes[$name] = $cipher->decryptAttribute(
                (string) $name,
                Base64UrlSafe::decodeNoPadding($value),
                $key,
                $recentMerkleRoot
            );
        }

        foreach ($optional as $name) {
            if (isset($attributes[$name])) {
                $required[] = $name;
            }
        }
        $fields = [];
        foreach ($required as $name) {
            if (!is_string($attributes[$name] ?? null)) {
                throw new InputException("Expected a string field for $name");
            }
            $fields[$name] = $attributes[$name];
        }
        return $fields;
    }

    public function hasKey(string $attribute): bool
    {
        return array_key_exists($attribute, $this->keys);
    }

    public function isEmpty(): bool
    {
        return count($this->keys) === 0;
    }

    public function getVersion(): ProtocolVersion
    {
        return $this->version;
    }
}
