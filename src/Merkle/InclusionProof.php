<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Merkle;

use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    JsonException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Enums\ProtocolVersion;
use JsonSerializable;
use Override;
use ParagonIE\ConstantTime\Base64UrlSafe;
use SodiumException;
use function is_object, json_decode, json_last_error_msg;

final readonly class InclusionProof implements JsonSerializable
{
    /**
     * @param int $index
     * @param string[] $proof
     */
    public function __construct(
        public int   $index,
        public array $proof
    ) {}

    /**
     * @throws JsonException
     */
    public static function fromString(string $json): InclusionProof
    {
        $decoded = json_decode($json);
        if (!is_object($decoded)) {
            throw new JsonException('Invalid JSON: ' . json_last_error_msg());
        }
        if (!is_int($decoded->index ?? null)) {
            throw new JsonException('Expected an integer leaf index');
        }
        if (!is_array($decoded->proof ?? null)) {
            throw new JsonException('Expected an array of proof nodes');
        }
        $proof = [];
        foreach ($decoded->proof as $node) {
            if (!is_string($node)) {
                throw new JsonException('Expected a string proof node');
            }
            $proof[] = Base64UrlSafe::decodeNoPadding($node);
        }

        return new self(
            $decoded->index,
            $proof
        );
    }

    /**
     * @throws InputException
     * @throws NotImplementedException
     */
    public static function fromV1Fields(string $index, array $path): self
    {
        return new self(
            Tree::decodeCoordinate($index),
            ProtocolVersion::V1->decodeMerklePath($path)
        );
    }

    /**
     * @throws SodiumException
     */
    public function verifyEntry(string $entry, int $size, string $root): bool
    {
        if (strlen($entry) !== 2484 || !array_is_list($this->proof)) {
            return false;
        }
        $tree = new Tree(version: ProtocolVersion::V1);
        return $tree->verifyLeafHash($root, $tree->hashLeaf($entry), $size, $this);
    }

    #[Override]
    public function jsonSerialize(): array
    {
        $proof = [];
        foreach ($this->proof as $p) {
            $proof [] = Base64UrlSafe::encodeUnpadded($p);
        }
        return [
            'index' => $this->index,
            'proof' => $proof,
        ];
    }
}
