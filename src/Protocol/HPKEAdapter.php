<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HPKE\Factory;
use ParagonIE\HPKE\HPKE;
use ParagonIE\HPKE\HPKEException;
use ParagonIE\HPKE\Interfaces\{
    DecapsKeyInterface,
    EncapsKeyInterface
};
use ParagonIE\HPKE\KEM\PostQuantumKEM;
use SensitiveParameter;
use function hash_equals, hash_hmac, preg_match, str_starts_with, strlen, substr;

class HPKEAdapter
{
    public const string HPKE_PREFIX = 'hpke:';
    public const string DEFAULT_INFO = 'fedi-e2ee/public-key-directory:v1:protocol-message';
    public const string KEY_ID_DOMAIN = 'fedi-e2ee/public-key-directory:v1:key-id';

    /**
     * @throws HPKEException
     */
    public function __construct(
        private readonly HPKE  $hpke,
        public readonly string $info = self::DEFAULT_INFO,
    ) {
        if ($info !== self::DEFAULT_INFO) {
            throw new HPKEException('Invalid PKD HPKE info');
        }
    }

    /**
     * @throws HPKEException
     */
    public static function default(): self
    {
        return new HPKEAdapter(Factory::xwing_hkdf_sha256_chacha20poly1305());
    }

    /**
     * Is this string an HPKE-encrypted ciphertext with the hpke: prefix?
     *
     * @api
     */
    public function isHpkeCiphertext(string $message): bool
    {
        if (!str_starts_with($message, self::HPKE_PREFIX)) {
            return false;
        }
        return preg_match(
                '#^[A-Za-z0-9_-]+\z#',
                substr($message, strlen(self::HPKE_PREFIX))
            ) === 1;
    }

    /**
     * Decrypt the payload.
     *
     * @throws HPKEException
     */
    public function open(
        DecapsKeyInterface $decapsKey,
        EncapsKeyInterface $encapsKey,
        string $payload,
    ): string {
        if (strlen($payload) < 5) {
            throw new HPKEException('Invalid payload: too short');
        }
        $header = substr($payload, 0, 5);
        if (!hash_equals(self::HPKE_PREFIX, $header)) {
            throw new HPKEException('Invalid payload header');
        }
        $remainder = substr($payload, 5);
        if (!preg_match('#^[A-Za-z0-9-_]+\z#', $remainder)) {
            throw new HPKEException('HPKE ciphertext must be base64url encoded without padding');
        }
        $this->requirePostQuantumKem();
        $bytes = Base64UrlSafe::decodeNoPadding($remainder);
        if (strlen($bytes) < $this->hpke->kem->getHeaderLength() + $this->hpke->aead->tagLength()) {
            throw new HPKEException('Truncated HPKE ciphertext');
        }
        return $this->hpke->openBase(
            sk: $decapsKey,
            ciphertext: $bytes,
            aad: $this->keyId($encapsKey),
            info: $this->info,
        );
    }

    /**
     * Encrypt a message using the Encapsulation Key.
     *
     * @throws HPKEException
     */
    public function seal(
        EncapsKeyInterface $encapsKey,
        #[SensitiveParameter] string $plaintext,
    ): string {
        $this->requirePostQuantumKem();
        return self::HPKE_PREFIX . Base64UrlSafe::encodeUnpadded(
            $this->hpke->sealBase(
                pk: $encapsKey,
                plaintext: $plaintext,
                aad: $this->keyId($encapsKey),
                info: $this->info,
            )
        );
    }

    /**
     * Calculate the Key-ID deterministically from an HPKE Encapsulation Key and the configured hash function.
     *
     * @psalm-suppress NoInterfaceProperties
     */
    public function keyId(EncapsKeyInterface $encapsKey): string
    {
        $hashAlgo = $this->hpke->kdf->hash->value ?? null;
        if (!is_string($hashAlgo)) {
            throw new HPKEException('The KDF must expose its hash algorithm for key IDs');
        }
        $keyBytes = $encapsKey->bytes ?? null;
        if (!is_string($keyBytes)) {
            throw new HPKEException('The encapsulation key must expose its encoded bytes');
        }
        return hash_hmac($hashAlgo, self::KEY_ID_DOMAIN, $keyBytes, true);
    }

    /**
     * @throws HPKEException
     */
    public function encodedKeyId(EncapsKeyInterface $encapsKey): string
    {
        return Base64UrlSafe::encodeUnpadded($this->keyId($encapsKey));
    }

    /**
     * @throws HPKEException
     */
    private function requirePostQuantumKem(): void
    {
        if (!$this->hpke->kem instanceof PostQuantumKEM) {
            throw new HPKEException('PKD requires a post-quantum KEM');
        }
    }

    /**
     * @throws HPKEException
     */
    public function suite(): string
    {
        $this->requirePostQuantumKem();
        return str_replace('MLKEM768-X25519,', 'X-Wing,', $this->hpke->getSuiteName());
    }
}
