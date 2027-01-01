<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Enums;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeVersionInterface;
use FediE2EE\PKD\Crypto\AttributeEncryption\Version1;
use FediE2EE\PKD\Crypto\Exceptions\NotImplementedException;
use FediE2EE\PKD\Crypto\Exceptions\InputException;
use ParagonIE\ConstantTime\Base64UrlSafe;

enum ProtocolVersion: string
{
    case V1 = 'v1';
    case V2 = 'v2';

    public static function default(): self
    {
        return self::V1;
    }

    public function getSigningKeyAlgorithms(): array
    {
        return match ($this) {
            self::V1 => [SigningAlgorithm::ED25519, SigningAlgorithm::MLDSA44],
            self::V2 => [SigningAlgorithm::MLDSA44],
        };
    }

    public function getHttpSignatureAlgorithms(): array
    {
        return match ($this) {
            self::V1 => [SigningAlgorithm::ED25519, SigningAlgorithm::MLDSA44],
            self::V2 => [SigningAlgorithm::MLDSA44],
        };
    }

    public function getPublicKeyDirectoryAlgorithms(): array
    {
        return match ($this) {
            self::V1, self::V2 => [SigningAlgorithm::MLDSA44],
        };
    }

    public function isAlgorithmPermitted(SigningAlgorithm $algorithm, Purpose $purpose): bool
    {
        $allowList = match ($purpose) {
            Purpose::PUBLIC_KEY_DIRECTORY => $this->getPublicKeyDirectoryAlgorithms(),
            Purpose::HTTP_SIGNATURES => $this->getHttpSignatureAlgorithms(),
        };
        return in_array($algorithm, $allowList, true);
    }

    public function getAttributeEncryption(): AttributeVersionInterface
    {
        return match ($this) {
            self::V1 =>
                new Version1(),
            default =>
                throw new NotImplementedException("Version {$this->value} has no attribute encryption protocol"),
        };
    }

    /**
     * @throws InputException
     * @throws NotImplementedException
     * @api
     */
    public function decodeMerkleRoot(string $encoded): string
    {
        $prefix = 'pkd-mr-' . $this->value . ':';
        if (!str_starts_with($encoded, $prefix)) {
            throw new InputException('Unexpected Merkle root prefix');
        }
        return $this->decodeMerkleDigest(substr($encoded, strlen($prefix)));
    }

    /**
     * @throws InputException
     * @throws NotImplementedException
     * @return list<string>
     * @api
     */
    public function decodeMerklePath(array $encoded): array
    {
        if (!array_is_list($encoded)) {
            throw new InputException('Expected a list of proof nodes');
        }
        $path = [];
        foreach ($encoded as $node) {
            if (!is_string($node)) {
                throw new InputException('Expected a string proof node');
            }
            $path[] = $this->decodeMerkleDigest($node);
        }
        return $path;
    }

    /**
     * @throws InputException
     * @throws NotImplementedException
     */
    private function decodeMerkleDigest(string $encoded): string
    {
        $hash = $this->getDefaultMerkleTreeHash();
        $bytes = Base64UrlSafe::decodeNoPadding($encoded);
        $digestLength = strlen(hash($hash, '', true));
        if (strlen($bytes) !== $digestLength) {
            throw new InputException('Invalid Merkle digest length for ' . $this->value);
        }
        if (Base64UrlSafe::encodeUnpadded($bytes) !== $encoded) {
            throw new InputException('Noncanonical Merkle digest encoding');
        }
        return $bytes;
    }

    /**
     * @throws NotImplementedException
     */
    public function getDefaultMerkleTreeHash(): string
    {
        return match ($this) {
            self::V1 => 'sha256',
            default => throw new NotImplementedException("Version {$this->value} has no hash function"),
        };
    }
}
