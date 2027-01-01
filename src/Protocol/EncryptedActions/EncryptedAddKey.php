<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol\EncryptedActions;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Protocol\{
    ActionSchema,
    Actions\AddKey,
    EncryptedProtocolMessageInterface,
    Parser,
    ProtocolMessageInterface,
    ToStringTrait};
use FediE2EE\PKD\Crypto\PublicKey;
use GuzzleHttp\Exception\GuzzleException;
use Override;

class EncryptedAddKey implements EncryptedProtocolMessageInterface
{
    use ToStringTrait;

    private array $encrypted;

    public function __construct(array $encrypted)
    {
        $this->encrypted = $encrypted;
    }

    #[Override]
    public function getAction(): string
    {
        return 'AddKey';
    }

    #[Override]
    public function toArray(): array
    {
        $data = $this->encrypted;
        ksort($data);
        return $data;
    }

    #[Override]
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    #[Override]
    public function encrypt(AttributeKeyMap $keyMap, string $recentMerkleRoot): EncryptedProtocolMessageInterface
    {
        ActionSchema::validateKeys($this->getAction(), $this->encrypted, $keyMap);
        ActionSchema::validateWire($this->getAction(), $this->encrypted);
        return $this;
    }

    /**
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     */
    #[Override]
    public function decrypt(AttributeKeyMap $keyMap, string $recentMerkleRoot): ProtocolMessageInterface
    {
        ActionSchema::validateKeys($this->getAction(), $this->encrypted, $keyMap);
        $decrypted = $keyMap->decryptFields(
            $this->encrypted,
            $recentMerkleRoot,
            ['actor', 'public-key', 'time']
        );
        return new AddKey(
            $decrypted['actor'],
            PublicKey::fromString($decrypted['public-key']),
            Parser::timestamp($decrypted['time'])
        );
    }
}
