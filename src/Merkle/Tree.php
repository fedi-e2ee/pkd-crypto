<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Merkle;

use ParagonIE\ConstantTime\Base64UrlSafe;
use FediE2EE\PKD\Crypto\{
    Enums\ProtocolVersion,
    UtilTrait,
    Exceptions\InputException,
    Exceptions\CryptoException
};
use SodiumException;
use function array_search,
    array_unshift,
    count,
    hash,
    hash_algos,
    hash_equals,
    in_array,
    is_null,
    sodium_crypto_generichash,
    str_repeat,
    strlen;

//= https://www.rfc-editor.org/rfc/rfc9162.txt#section-2.1
//# it is a binary tree where each non-leaf node is a hash of its children.
/**
 * This is a Merkle Tree implementation that follows RFC 9162.
 * @link https://datatracker.ietf.org/doc/html/rfc9162
 * @api
 */
class Tree
{
    use UtilTrait;
    /** @var list<string> */
    protected array $leaves = [];
    protected ?string $root = null;
    private string $hashAlgo;
    protected ProtocolVersion $version;

    /**
     * @param string[] $leaves Leaves to insert
     * @param ?string $hashAlgo Hash function algorithm
     * @param ?ProtocolVersion $version Protocol version
     *
     * @throws CryptoException
     * @throws SodiumException
     */
    public function __construct(
        array           $leaves = [],
        ?string         $hashAlgo = null,
        ?ProtocolVersion $version = null
    ) {
        if (is_null($version)) {
            $version = ProtocolVersion::default();
        }
        if (is_null($hashAlgo)) {
            $hashAlgo = $version->getDefaultMerkleTreeHash();
        }
        if (!static::isHashFunctionAllowed($hashAlgo)) {
            throw new CryptoException('This hash function is not permitted: ' . $hashAlgo);
        }
        $this->version = $version;
        $this->hashAlgo = $hashAlgo;
        if (!empty($leaves)) {
            foreach ($leaves as $leaf) {
                $this->leaves[] = $this->hashLeaf($leaf);
            }
            $this->root = $this->getRootForSubtree(0, count($this->leaves));
        }
    }

    /**
     * @throws SodiumException
     * @api
     */
    public function addLeaf(string $leaf): void
    {
        $this->leaves[] = $this->hashLeaf($leaf);
        $this->root = $this->getRootForSubtree(0, count($this->leaves));
    }

    /**
     * @throws SodiumException
     */
    public function updateRoot(): void
    {
        $this->root = $this->getRootForSubtree(0, count($this->leaves));
    }

    public function getRoot(): ?string
    {
        return $this->root ?? $this->getRootForSubtree(0, 0);
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#merkle-root-encoding
    //# prefixed with a distinct prefix for the current protocol version followed by a colon
    /**
     * @api
     */
    public function getEncodedRoot(): string
    {
        $root = $this->getRoot() ?? $this->getRootForSubtree(0, 0);
        return 'pkd-mr-' . $this->version->value . ':' . Base64UrlSafe::encodeUnpadded($root);
    }

    /** Decode a wire-format leaf index or tree size. */
    public static function decodeCoordinate(string $number): int
    {
        if (!preg_match('/^(?:0|[1-9][0-9]*)\z/', $number) || (string) (int) $number !== $number) {
            throw new InputException('Invalid unsigned tree coordinate');
        }
        return (int) $number;
    }

    private static function validProofNode(mixed $node, int $digestLength): bool
    {
        return is_string($node) && strlen($node) === $digestLength;
    }

    public function getHashAlgorithm(): string
    {
        return $this->hashAlgo;
    }

    public function getSize(): int
    {
        return count($this->leaves);
    }

    /**
     * @throws CryptoException
     * @throws SodiumException
     */
    public function getInclusionProof(string $leaf): InclusionProof
    {
        $leafHash = $this->hashLeaf($leaf);
        $index = array_search($leafHash, $this->leaves, true);
        if ($index === false) {
            throw new CryptoException('Could not find index in leaves');
        }

        return new InclusionProof(
            $index,
            $this->generateInclusionSubProof($index, 0, count($this->leaves))
        );
    }

    /**
     * @return list<string>
     * @throws SodiumException
     */
    private function generateInclusionSubProof(int $index, int $start, int $end): array
    {
        $leafCount = $end - $start;
        if ($leafCount <= 1) {
            return [];
        }
        $k = self::getSplitPoint($leafCount);

        if ($index < ($start + $k)) {
            $proof = $this->generateInclusionSubProof($index, $start, $start + $k);
            $proof[] = $this->getRootForSubtree($start + $k, $end);
            return $proof;
        }
        $proof = $this->generateInclusionSubProof($index, $start + $k, $end);
        $proof[] = $this->getRootForSubtree($start, $start + $k);
        return $proof;
    }

    /**
     * @throws SodiumException
     */
    public function verifyInclusionProof(string $root, string $leaf, InclusionProof $proof): bool
    {
        return $this->verifyLeafHash($root, $this->hashLeaf($leaf), $this->getSize(), $proof);
    }

    /** Verify against an independently supplied size, using an already hashed leaf. */
    public function verifyLeafHash(string $root, string $leafHash, int $size, InclusionProof $proof): bool
    {
        $length = strlen($this->hashLeaf(''));
        if ($proof->index < 0 || $proof->index >= $size) {
            return false;
        }
        if (strlen($root) !== $length || strlen($leafHash) !== $length) {
            return false;
        }

        $fn = $proof->index;
        $sn = $size - 1;
        $r = $leafHash;

        foreach ($proof->proof as $p) {
            if ($sn === 0) {
                return false;
            }
            if (!self::validProofNode($p, $length)) {
                return false;
            }
            if (($fn & 1) === 1 || $fn === $sn) {
                $r = $this->hashNode($p, $r);
                while ((($fn & 1) === 0) && $fn !== 0) {
                    $fn >>= 1;
                    $sn >>= 1;
                }
            } else {
                $r = $this->hashNode($r, $p);
            }
            $fn >>= 1;
            $sn >>= 1;
        }

        return $sn === 0 && hash_equals($root, $r);
    }

    /**
     * @throws SodiumException
     * @api
     */
    public function getConsistencyProof(int $oldSize): ConsistencyProof
    {
        $newSize = $this->getSize();
        if ($oldSize > $newSize || $oldSize <= 0) {
            return new ConsistencyProof([]);
        }
        if ($oldSize === $newSize) {
            return new ConsistencyProof([]);
        }
        return new ConsistencyProof(
            $this->generateConsistencySubProof($oldSize, 0, $newSize, true)
        );
    }

    /**
     * @return list<string>
     * @throws SodiumException
     */
    protected function generateConsistencySubProof(int $m, int $start, int $end, bool $isRoot): array
    {
        $n = $end - $start;
        if ($m === $n) {
            if ($isRoot) {
                return [];
            }
            return [$this->getRootForSubtree($start, $end)];
        }
        $k = self::getSplitPoint($n);

        if ($m <= $k) {
            $proof = $this->generateConsistencySubProof($m, $start, $start + $k, $isRoot);
            $proof[] = $this->getRootForSubtree($start + $k, $end);
            return $proof;
        }
        $proof = $this->generateConsistencySubProof($m - $k, $start + $k, $end, false);
        $proof[] = $this->getRootForSubtree($start, $start + $k);
        return $proof;
    }

    /**
     * @throws SodiumException
     */
    protected function getRootForSubtree(int $start, int $end): string
    {
        $leafCount = $end - $start;
        if ($leafCount < 1) {
            if ($this->hashAlgo === 'blake2b') {
                return sodium_crypto_generichash('');
            }
            return hash($this->hashAlgo, '', true);
        }
        if ($leafCount === 1) {
            return $this->leaves[$start];
        }

        $k = self::getSplitPoint($leafCount);
        $left = $this->getRootForSubtree($start, $start + $k);
        $right = $this->getRootForSubtree($start + $k, $end);
        return $this->hashNode($left, $right);
    }

    /**
     * @throws SodiumException
     */
    public function verifyConsistencyProof(
        int $oldSize,
        int $newSize,
        ?string $oldRoot,
        string $newRoot,
        ConsistencyProof $proof
    ): bool {
        if ($oldSize < 0 || $oldSize > $newSize) {
            return false;
        }
        if (!array_is_list($proof->proof)) {
            return false;
        }
        if ($oldRoot === null) {
            return false;
        }

        $empty = $this->getRootForSubtree(0, 0);
        $length = strlen($empty);
        if (strlen($newRoot) !== $length || strlen($oldRoot) !== $length) {
            return false;
        }
        if ($oldSize === 0 && !hash_equals($empty, $oldRoot)) {
            return false;
        }
        foreach ($proof->proof as $node) {
            if (!self::validProofNode($node, $length)) {
                return false;
            }
        }

        if ($oldSize === $newSize) {
            return empty($proof->proof) && hash_equals($oldRoot, $newRoot);
        }
        if ($oldSize === 0) {
            return empty($proof->proof);
        }
        if (empty($proof->proof)) {
            return false;
        }

        $consistencyProof = $proof->proof;
        if (($oldSize & ($oldSize - 1)) === 0) {
            array_unshift($consistencyProof, $oldRoot);
        }

        $fn = $oldSize - 1;
        $sn = $newSize - 1;

        if (($fn & 1) === 1) {
            while ((($fn & 1) === 1)) {
                $fn >>= 1;
                $sn >>= 1;
            }
        }

        $fr = $consistencyProof[0];
        $sr = $consistencyProof[0];

        for ($i = 1; $i < count($consistencyProof); ++$i) {
            $c = $consistencyProof[$i];
            if ($sn === 0) {
                return false;
            }
            if (($fn & 1) === 1 || ($fn === $sn)) {
                $fr = $this->hashNode($c, $fr);
                $sr = $this->hashNode($c, $sr);
                while ((($fn & 1) === 0) && $fn !== 0) {
                    $fn >>= 1;
                    $sn >>= 1;
                }
            } else {
                $sr = $this->hashNode($sr, $c);
            }
            $fn >>= 1;
            $sn >>= 1;
        }

        return hash_equals($oldRoot, $fr)
            && hash_equals($newRoot, $sr)
            && ($sn === 0);
    }

    //= https://www.rfc-editor.org/rfc/rfc9162.txt#section-2.1.1
    //# MTH({d[0]}) = HASH(0x00 || d[0]).
    /**
     * @throws SodiumException
     */
    public function hashLeaf(string $leaf): string
    {
        if ($this->hashAlgo === 'blake2b') {
            return sodium_crypto_generichash("\x00" . $leaf);
        }
        return hash($this->hashAlgo, "\x00" . $leaf, true);
    }

    //= https://www.rfc-editor.org/rfc/rfc9162.txt#section-2.1.1
    //# MTH(D_n) = HASH(0x01 || MTH(D[0:k]) || MTH(D[k:n])),
    /**
     * @throws SodiumException
     */
    public function hashNode(string $left, string $right): string
    {
        if ($this->hashAlgo === 'blake2b') {
            return sodium_crypto_generichash("\x01" . $left . $right);
        }
        return hash($this->hashAlgo, "\x01" . $left . $right, true);
    }

    /**
     * Get the largest power of 2 smaller than $n.
     *
     * @param int $n
     * @return int
     */
    public static function getSplitPoint(int $n): int
    {
        if ($n < 2) {
            return 0;
        }
        $k = 1;
        while ($k <= intdiv($n - 1, 2)) {
            $k <<= 1;
        }
        return $k;
    }

    /**
     * Is this hash function allowed?
     *
     * You may override this in your child clases, but you take full responsibility if something stupid happens.
     *
     * @param string $hashAlgo
     * @return bool
     */
    public static function isHashFunctionAllowed(string $hashAlgo): bool
    {
        if ($hashAlgo === 'blake2b') {
            return true; // maps to sodium_crypto_generichash
        }
        if (!in_array($hashAlgo, hash_algos(), true)) {
            // Unknown hash algorithm
            return false;
        }
        return in_array(
            $hashAlgo,
            [
                'blake2b', // maps to sodium_crypto_generichash
                'sha256',
                'sha384',
                'sha512',
                'sha512/224',
                'sha512/256',
                'sha3-256',
                'sha3-384',
                'sha3-512',
            ],
            true
        );
    }
}
