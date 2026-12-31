<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol\Actions;

use DateTimeImmutable;
use DateTimeInterface;
use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Protocol\{
    ActionSchema,
    EncryptedActions\EncryptedUndoFireproof,
    EncryptedProtocolMessageInterface,
    Handler,
    ProtocolMessageInterface,
    ToStringTrait
};
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Override;
use function is_null;

class UndoFireproof implements ProtocolMessageInterface
{
    use ToStringTrait;

    private string $actor;
    private DateTimeImmutable $time;

    /**
     * @throws NetworkException
     * @throws GuzzleException
     * @throws JsonException
     * @throws InputException
     */
    public function __construct(string $actor, ?DateTimeInterface $time = null)
    {
        $this->actor = Handler::getWebFinger()->canonicalize($actor);
        if (is_null($time)) {
            $this->time = new DateTimeImmutable('NOW');
        } elseif ($time instanceof DateTimeImmutable) {
            $this->time = $time;
        } else {
            $this->time = DateTimeImmutable::createFromInterface($time);
        }
    }

    #[Override]
    public function getAction(): string
    {
        return 'UndoFireproof';
    }

    /**
     * @api
     */
    public function getActor(): string
    {
        return $this->actor;
    }

    /** @return array<string, string> */
    #[Override]
    public function toArray(): array
    {
        $data = [
            'actor' => $this->actor,
            'time' => $this->time->format('U'),
        ];
        ksort($data);
        return $data;
    }

    #[Override]
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    /**
     * @throws InputException
     * @throws NotImplementedException
     */
    #[Override]
    public function encrypt(AttributeKeyMap $keyMap, string $recentMerkleRoot): EncryptedProtocolMessageInterface
    {
        $output = [];
        $plaintext = $this->toArray();
        ActionSchema::validateKeys($this->getAction(), $plaintext, $keyMap);
        $encryptor = $keyMap->getVersion()->getAttributeEncryption();
        foreach ($plaintext as $key => $value) {
            $symKey = $keyMap->getKey($key);
            if ($symKey) {
                $output[$key] = Base64UrlSafe::encodeUnpadded(
                    $encryptor->encryptAttribute($key, $value, $symKey, $recentMerkleRoot)
                );
            } else {
                $output[$key] = $value;
            }
        }
        return new EncryptedUndoFireproof($output);
    }
}
