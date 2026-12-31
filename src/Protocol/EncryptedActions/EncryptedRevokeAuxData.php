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
    Actions\RevokeAuxData,
    EncryptedProtocolMessageInterface,
    Parser,
    ProtocolMessageInterface,
    ToStringTrait
};
use GuzzleHttp\Exception\GuzzleException;
use Override;
use SodiumException;

class EncryptedRevokeAuxData implements EncryptedProtocolMessageInterface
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
        return 'RevokeAuxData';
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
            ['actor', 'aux-type', 'time'],
            ['aux-data', 'aux-id']
        );
        return new RevokeAuxData(
            $decrypted['actor'],
            $decrypted['aux-type'],
            $decrypted['aux-data'] ?? null,
            $decrypted['aux-id'] ?? null,
            Parser::timestamp($decrypted['time'])
        );
    }
}
