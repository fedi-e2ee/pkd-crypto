<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\{
    Enums\ProtocolVersion,
    SymmetricKey,
    UtilTrait
};
use GuzzleHttp\Exception\GuzzleException;
use JsonException as BaseJsonException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use Random\RandomException;
use SodiumException;
use function in_array, is_null, is_string;

class Bundle
{
    use UtilTrait;
    private readonly ProtocolVersion $version;

    /**
     * @throws BundleException
     */
    public function __construct(
        private readonly string          $action,
        private readonly array           $message,
        private readonly string          $recentMerkleRoot,
        private readonly string          $signature,
        private readonly AttributeKeyMap $symmetricKeys,
        private readonly string          $pkdContext = 'https://github.com/fedi-e2ee/public-key-directory/v1',
        private readonly ?string         $otp = null,
        private readonly ?string         $revocationToken = null,
        ?ProtocolVersion $version = null,
    ) {
        if ($pkdContext !== SignedMessage::PKD_CONTEXT) {
            throw new BundleException('Invalid protocol context');
        }
        if (is_null($version)) {
            $version = ProtocolVersion::default();
        }
        $this->version = $version;
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CryptoException
     * @throws InputException
     */
    public static function fromJson(
        string $json,
        ?AttributeKeyMap $symmetricKeys = null,
        ?ProtocolVersion $version = null,
    ): self {
        if (empty($json)) {
            throw new BundleException('Empty JSON string');
        }
        $wire = CanonicalJson::object($json);
        $data = (array) $wire;
        $action = $data['action'] ?? null;
        if (!is_string($action)) {
            throw new InputException('Expected a string action');
        }

        if ($action === 'RevokeKeyThirdParty') {
            return new self(
                action: $action,
                message: [],
                recentMerkleRoot: '',
                signature: '',
                symmetricKeys: new AttributeKeyMap(),
                revocationToken: self::stringField($data, 'revocation-token'),
                version: $version,
            );
        }

        self::assertAllArrayKeysExist($data, '!pkd-context', 'message', 'signature');
        if ($data['!pkd-context'] !== SignedMessage::PKD_CONTEXT) {
            throw new BundleException('Invalid protocol context');
        }
        if (!$data['message'] instanceof \stdClass) {
            throw new BundleException('Expected a JSON object in the message field');
        }
        $root = '';
        if ($action !== 'Checkpoint' || isset($data['recent-merkle-root'])) {
            $root = self::stringField($data, 'recent-merkle-root');
        }
        if (is_null($symmetricKeys)) {
            $keys = $data['symmetric-keys'] ?? [];
            if (!$keys instanceof \stdClass && $keys !== []) {
                throw new BundleException('symmetric-keys must be an object');
            }
            $symmetricKeys = new AttributeKeyMap();
            foreach ((array) $keys as $attribute => $key) {
                if (!is_string($key)) {
                    throw new BundleException('Each symmetric-key must be a string');
                }
                $symmetricKeys->addKey((string) $attribute, new SymmetricKey(Base64UrlSafe::decodeNoPadding($key)));
            }
        }

        // BurnDown has otp at the top level (not in the message map).
        $otp = null;
        if ($action === 'BurnDown' && isset($data['otp'])) {
            $otp = self::stringField($data, 'otp');
        }

        return new self(
            $action,
            (array) $data['message'],
            $root,
            Base64UrlSafe::decodeNoPadding(self::stringField($data, 'signature')),
            $symmetricKeys,
            otp: $otp,
            version: $version,
        );
    }

    /**
     * @throws BundleException
     * @throws BaseJsonException
     */
    public function toJson(): string
    {
        // RevokeKeyThirdParty has a minimal structure.
        if ($this->action === 'RevokeKeyThirdParty') {
            $data = [
                'action' => $this->action,
                'revocation-token' => $this->revocationToken,
            ];
            return CanonicalJson::encode($data);
        }

        $symmetricKeys = [];
        foreach ($this->symmetricKeys->getAttributes() as $attribute) {
            $key = $this->symmetricKeys->getKey($attribute);
            if ($key) {
                $symmetricKeys[$attribute] = Base64UrlSafe::encodeUnpadded(
                    $key->getBytes()
                );
            }
        }

        $data = [
            '!pkd-context' => $this->pkdContext,
            'action' => $this->action,
            'message' => (object) $this->message,
            'recent-merkle-root' => $this->recentMerkleRoot,
            'signature' =>
                Base64UrlSafe::encodeUnpadded($this->signature),
            'symmetric-keys' => (object) $symmetricKeys,
        ];
        if ($this->action === 'Checkpoint') {
            unset($data['recent-merkle-root']);
        }
        if ($this->otp !== null) {
            $data['otp'] = $this->otp;
        }

        return CanonicalJson::encode($data);
    }

    public function getAction(): string
    {
        return $this->action;
    }

    public function getMessage(): array
    {
        return $this->message;
    }

    public function getRecentMerkleRoot(): string
    {
        return $this->recentMerkleRoot;
    }

    public function getSignature(): string
    {
        return $this->signature;
    }

    public function getSymmetricKeys(): AttributeKeyMap
    {
        return $this->symmetricKeys;
    }

    public function getOtp(): ?string
    {
        return $this->otp;
    }

    public function getRevocationToken(): ?string
    {
        return $this->revocationToken;
    }

    /**
     * @return SignedMessage
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public function toSignedMessage(): SignedMessage
    {
        return SignedMessage::fromBundle($this, $this->version);
    }

    /**
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     */
    public function innerMessage(): ProtocolMessageInterface
    {
        $parser = new Parser();
        if (in_array($this->getAction(), Parser::PLAINTEXT_ACTIONS, true)) {
            return $parser->getUnencryptedMessage($this);
        }
        return $parser->getEncryptedMessage($this);
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     */
    public function toString(): string
    {
        return $this->toJson();
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     */
    public function __toString(): string
    {
        return $this->toJson();
    }
}
