<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\{
    PublicKey,
    SecretKey,
    UtilTrait
};
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use Random\RandomException;
use SodiumException;

final readonly class LogEntry
{
    use UtilTrait;

    /**
     * @throws CryptoException
     */
    public function __construct(
        public string $recordHash,
        public string $signature,
        public string $keyHash
    ) {
        if (strlen($recordHash) !== 32) {
            throw new CryptoException('Expected a 32-byte record hash');
        }
        if (strlen($signature) !== 2420) {
            throw new CryptoException('Expected a 2420-byte directory signature');
        }
        if (strlen($keyHash) !== 32) {
            throw new CryptoException('Expected a 32-byte directory key hash');
        }
    }


    public static function recordHash(string $record): string
    {
        return hash('sha256', ProtocolPayload::canonicalRecord($record), true);
    }

    /**
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public static function sign(string $record, SecretKey $key): self
    {
        self::assertKeyIsAllowed($key);
        $hash = self::recordHash($record);
        return new self(
            $hash,
            $key->sign($hash),
            hash('sha256', $key->getPublicKey()->getBytes(), true)
        );
    }

    /**
     * @throws CryptoException
     */
    public static function decode(string $bytes): self
    {
        if (strlen($bytes) !== 2484) {
            throw new CryptoException('Expected a 2484-byte v1 log entry');
        }
        return new self(
            substr($bytes, 0, 32),
            substr($bytes, 32, 2420),
            substr($bytes, 2452)
        );
    }

    /**
     * @throws CryptoException
     */
    public static function fromEncoded(string $entry): self
    {
        return self::decode(Base64UrlSafe::decodeNoPadding($entry));
    }

    public function encode(): string
    {
        return $this->recordHash . $this->signature . $this->keyHash;
    }

    /**
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public function verify(PublicKey $key, string $record): bool
    {
        return hash_equals($this->recordHash, self::recordHash($record)) && $this->verifyDirectory($key);
    }

    /**
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public function verifyDirectory(PublicKey $key): bool
    {
        self::assertKeyIsAllowed($key);
        return hash_equals($this->keyHash, hash('sha256', $key->getBytes(), true))
            && $key->verify($this->signature, $this->recordHash);
    }
}
