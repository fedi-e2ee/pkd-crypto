<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol\EncryptedActions;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Protocol\{
    Actions\AddAuxData,
    EncryptedProtocolMessageInterface,
    Parser,
    ProtocolMessageInterface,
    ToStringTrait
};
use GuzzleHttp\Exception\GuzzleException;
use Override;

class EncryptedAddAuxData implements EncryptedProtocolMessageInterface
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
        return 'AddAuxData';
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
        // Already encrypted
        return $this;
    }

    /**
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     */
    #[Override]
    public function decrypt(AttributeKeyMap $keyMap, string $recentMerkleRoot): ProtocolMessageInterface
    {
        $decrypted = $keyMap->decryptFields(
            $this->encrypted,
            $recentMerkleRoot,
            ['actor', 'aux-type', 'aux-data', 'time'],
            ['aux-id']
        );
        return new AddAuxData(
            $decrypted['actor'],
            $decrypted['aux-type'],
            $decrypted['aux-data'],
            $decrypted['aux-id'] ?? null,
            Parser::timestamp($decrypted['time'])
        );
    }
}
