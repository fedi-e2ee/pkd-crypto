<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\{
    Enums\ProtocolVersion,
    Merkle\IncrementalTree,
    Merkle\Tree,
    PublicKey,
    SecretKey,
    UtilTrait
};
use JsonException as BaseJsonException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use Random\RandomException;
use SodiumException;
use function hash_equals, is_string, json_encode, json_last_error_msg, time;

class Cosignature
{
    use UtilTrait;

    public const string CONTEXT = 'fedi-e2ee-v1:cosignature';

    protected ProtocolVersion $version;

    /**
     * @throws CryptoException
     * @throws NotImplementedException
     */
    public function __construct(
        protected IncrementalTree $state,
        ?ProtocolVersion $version = null,
    ) {
        if (is_null($version)) {
            $version = ProtocolVersion::default();
        }
        if ($state->getHashAlgorithm() !== $version->getDefaultMerkleTreeHash()) {
            throw new CryptoException('Incorrect tree hash algorithm for this protocol version');
        }
        $this->version = $version;
    }

    /**
     * Return a new instance of Cosignature with the new record appended.
     *
     * @throws CryptoException
     * @throws SodiumException
     */
    public function append(HistoricalRecord $record, string $expectedMerkleRoot): self
    {
        $clone = clone $this->state;
        $clone->addLeaf($record->serializeForMerkle());
        if (!hash_equals($expectedMerkleRoot, $clone->getEncodedRoot())) {
            throw new CryptoException('Merkle Root mismatch for appended record');
        }
        $this->state = $clone;
        return $this;
    }

    /**
     * Cosign this Merkle Tree root.
     *
     * @param SecretKey $sk My signing key for this cosignature
     * @param string $logUrl Canonical HTTPS URL of this log
     * @return string
     *
     * @throws CryptoException
     * @throws JsonException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     * @throws RandomException
     */
    public function cosign(SecretKey $sk, string $logUrl): string
    {
        self::assertKeyIsAllowed($sk, $this->version);
        $payload = [
            '!pkd-context' => self::CONTEXT,
            'current-time' => (string) (time()),
            'log-url' => $logUrl,
            'tree-size' => (string) $this->state->getSize(),
            'merkle-root' => $this->state->getEncodedRoot(),
        ];
        $signature = $sk->sign(self::signatureInput($payload));
        $payload['signature'] = Base64UrlSafe::encodeUnpadded($signature);
        $encoded = json_encode(
            $payload,
            JSON_PRESERVE_ZERO_FRACTION | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
        if (!is_string($encoded)) {
            throw new JsonException('Failed to encode JSON: ' . json_last_error_msg());
        }
        return $encoded;
    }

    /**
     * Verify a cosignature.
     *
     * @param PublicKey $pk
     * @param string $json
     * @param ?ProtocolVersion $version
     * @return array
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CryptoException
     * @throws InputException
     * @throws MLDSAInternalException
     * @throws SodiumException
     */
    public static function verifyCosignature(
        PublicKey $pk,
        string $json,
        ?ProtocolVersion $version = null
    ): array {
        self::assertKeyIsAllowed($pk, $version);
        $payload = (array) CanonicalJson::object($json);
        $input = self::signatureInput($payload);
        $signature = $payload['signature'] ?? null;
        if (!is_string($signature)) {
            throw new CryptoException('invalid signature');
        }
        if (!$pk->verify(Base64UrlSafe::decodeNoPadding($signature), $input)) {
            throw new CryptoException('invalid signature');
        }
        return $payload;
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CryptoException
     * @throws InputException
     * @throws MLDSAInternalException
     * @throws SodiumException
     */
    public static function verifyHead(
        PublicKey $key,
        string $json,
        string $logUrl,
        string $size,
        string $root
    ): bool {
        $head = self::verifyCosignature($key, $json);
        return $head['log-url'] === $logUrl
            && $head['tree-size'] === $size
            && $head['merkle-root'] === $root;
    }

    /**
     * @throws CryptoException
     * @throws InputException
     */
    public static function signatureInput(array $payload): string
    {
        $pieces = [];
        foreach (['!pkd-context', 'current-time', 'log-url', 'tree-size', 'merkle-root'] as $name) {
            if (!is_string($payload[$name] ?? null)) {
                throw new CryptoException('Missing or invalid cosignature field ' . $name);
            }
            $pieces[] = $name;
            $pieces[] = $payload[$name];
        }
        $size = Tree::decodeCoordinate($payload['tree-size']);
        $root = ProtocolVersion::V1->decodeMerkleRoot($payload['merkle-root']);
        if ($payload['!pkd-context'] !== self::CONTEXT) {
            throw new CryptoException('Invalid cosignature context');
        }

        $timestamp = $payload['current-time'];
        if ((string) (int) $timestamp !== $timestamp) {
            throw new CryptoException('Invalid cosignature timestamp');
        }

        $url = $payload['log-url'];
        if (!str_starts_with($url, 'https://') || !filter_var($url, FILTER_VALIDATE_URL)) {
            throw new CryptoException('Expected an HTTPS log URL');
        }

        if ($size === 0 && !hash_equals(hash('sha256', '', true), $root)) {
            throw new CryptoException('Incorrect empty-tree root');
        }
        return self::preAuthEncode($pieces);
    }

    public function getTree(): IncrementalTree
    {
        return $this->state;
    }
}
