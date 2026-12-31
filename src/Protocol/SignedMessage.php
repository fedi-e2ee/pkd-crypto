<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\{
    Enums\ProtocolVersion,
    PublicKey,
    SecretKey,
    UtilTrait};
use ParagonIE\ConstantTime\Base64UrlSafe;
use Override;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\Exception\PQCryptoCompatException;
use Random\RandomException;
use SodiumException;

//= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#protocol-signatures
//# Every [Protocol Message](#protocol-messages) will contain a digital signature.
final class SignedMessage implements \JsonSerializable
{
    use ToStringTrait;
    use UtilTrait;

    public const string PKD_CONTEXT = 'https://github.com/fedi-e2ee/public-key-directory/v1';

    private ProtocolMessageInterface $message;
    private string $recentMerkleRoot;
    private ?string $signature;
    private ProtocolVersion $version;
    private ?array $wireMessage = null;

    public function __construct(
        ProtocolMessageInterface $message,
        string $recentMerkleRoot,
        ?string $signature = null,
        ?ProtocolVersion $version = null,
    ) {
        $this->message = $message;
        $this->recentMerkleRoot = $recentMerkleRoot;
        $this->signature = $signature;
        if (is_null($version)) {
            $version = ProtocolVersion::default();
        }
        $this->version = $version;
    }

    /**
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public static function fromBundle(Bundle $bundle, ProtocolVersion $version): self
    {
        $signed = new self($bundle->innerMessage(), $bundle->getRecentMerkleRoot(), $bundle->getSignature(), $version);
        $signed->wireMessage = $bundle->getMessage();
        return $signed;
    }

    public static function init(
        ProtocolMessageInterface $message,
        string $recentMerkleRoot,
        SecretKey $sk,
        ?ProtocolVersion $version = null
    ): SignedMessage {
        $self = new SignedMessage($message, $recentMerkleRoot, null, $version);
        $self->sign($sk);
        return $self;
    }

    /**
     * @throws CryptoException
     */
    public function getDecryptedContents(AttributeKeyMap $keyMap): array
    {
        if ($this->message instanceof EncryptedProtocolMessageInterface) {
            $toArray = $this->decrypt($keyMap)->toArray();
        } else {
            $toArray = $this->message->toArray();
        }
        $data = [
            '!pkd-context' => self::PKD_CONTEXT,
            'action' => $this->message->getAction(),
            'message' => $toArray,
            'recent-merkle-root' => $this->recentMerkleRoot
        ];
        if ($data['action'] === 'Checkpoint') {
            unset($data['recent-merkle-root']);
        }
        ksort($data);
        return $data;
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#protocol-signatures
    //# Each digital signature will be calculated over the following information
    /**
     * @throws CryptoException
     */
    public function encodeForSigning(): string
    {
        $message = (object) ($this->wireMessage ?? $this->message->toArray());
        return ProtocolPayload::ordinaryInput(
            $this->message->getAction(),
            $message,
            $this->recentMerkleRoot
        );
    }

    /**
     * @throws CryptoException
     */
    public function replayIdentifier(): string
    {
        return hash('sha256', $this->encodeForSigning(), true);
    }

    /**
     * @throws CryptoException
     */
    public function encrypt(AttributeKeyMap $keyMap): ProtocolMessageInterface
    {
        if ($this->message instanceof EncryptedProtocolMessageInterface) {
            throw new CryptoException('message is already encrypted');
        }
        return $this->message->encrypt($keyMap, $this->recentMerkleRoot);
    }

    /**
     * @throws CryptoException
     */
    public function decrypt(AttributeKeyMap $keyMap): ProtocolMessageInterface
    {
        if (!($this->message instanceof EncryptedProtocolMessageInterface)) {
            throw new CryptoException('message is not encrypted');
        }
        return $this->message->decrypt($keyMap, $this->recentMerkleRoot);
    }

    /**
     * @api
     */
    public function getInnerMessage(): ProtocolMessageInterface
    {
        return $this->message;
    }

    /**
     * @throws NotImplementedException
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws SodiumException
     * @throws PQCryptoCompatException
     * @throws RandomException
     */
    public function sign(SecretKey $key): string
    {
        self::assertKeyIsAllowed($key, $this->version);
        $fields = $this->wireMessage ?? $this->message->toArray();
        ActionSchema::validateWire($this->message->getAction(), $fields);
        $this->wireMessage = $fields;
        $this->signature = $key->sign($this->encodeForSigning());
        return $this->getSignature();
    }

    public function getRecentMerkleRoot(): string
    {
        return $this->recentMerkleRoot;
    }

    /**
     * @throws CryptoException
     */
    public function getSignature(): string
    {
        if (is_null($this->signature)) {
            throw new CryptoException('Protocol Message is not signed');
        }
        return Base64UrlSafe::encodeUnpadded($this->signature);
    }

    /**
     * @throws NotImplementedException
     * @throws CryptoException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws MLDSAInternalException
     */
    public function verify(PublicKey $key, ?string $signature = null): bool
    {
        self::assertKeyIsAllowed($key, $this->version);
        if (is_null($signature)) {
            if (is_null($this->signature)) {
                throw new CryptoException('Protocol Message is not signed');
            }
            $sig = $this->signature;
        } else {
            $sig = Base64UrlSafe::decodeNoPadding($signature);
        }
        $valid = $key->verify($sig, $this->encodeForSigning());
        if ($valid && !is_null($signature)) {
            $this->signature = $sig;
        }
        return $valid;
    }

    /**
     * @return array{'!pkd-context': string, action: string, message: array, 'recent-merkle-root'?: string, signature: string}
     * @throws CryptoException
     */
    public function toArray(): array
    {
        $data = [
            '!pkd-context' => self::PKD_CONTEXT,
            'action' => $this->message->getAction(),
            'message' => $this->wireMessage ?? $this->message->toArray(),
            'recent-merkle-root' => $this->getRecentMerkleRoot(),
            'signature' => $this->getSignature(),
        ];
        if ($data['action'] === 'Checkpoint') {
            unset($data['recent-merkle-root']);
        }
        return $data;
    }

    /**
     * @throws CryptoException
     */
    #[Override]
    public function jsonSerialize(): array
    {
        $data = $this->toArray();
        if (array_is_list($data['message'])) {
            $data['message'] = (object) $data['message'];
        }
        return $data;
    }

    public function toString(): string
    {
        return CanonicalJson::encode($this->jsonSerialize());
    }
}
