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
    Actions\BurnDown,
    EncryptedProtocolMessageInterface,
    Parser,
    ProtocolMessageInterface,
    ToStringTrait
};
use GuzzleHttp\Exception\GuzzleException;
use Override;
use SodiumException;

class EncryptedBurnDown implements EncryptedProtocolMessageInterface
{
    use ToStringTrait;
    private array $encrypted;

    public function __construct(array $encrypted, private readonly ?string $otp = null)
    {
        $this->encrypted = $encrypted;
    }

    #[Override]
    public function getAction(): string
    {
        return 'BurnDown';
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
        $decrypted = $keyMap->decryptFields(
            $this->encrypted,
            $recentMerkleRoot,
            ['actor', 'operator', 'time']
        );
        return new BurnDown(
            $decrypted['actor'],
            $decrypted['operator'],
            Parser::timestamp($decrypted['time']),
            $this->otp
        );
    }
}
