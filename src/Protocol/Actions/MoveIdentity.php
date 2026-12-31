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
    EncryptedActions\EncryptedMoveIdentity,
    EncryptedProtocolMessageInterface,
    Handler,
    ProtocolMessageInterface,
    ToStringTrait
};
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Override;
use function is_null;

class MoveIdentity implements ProtocolMessageInterface
{
    use ToStringTrait;

    private string $oldActor;
    private string $newActor;
    private DateTimeImmutable $time;

    /**
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     */
    public function __construct(string $oldActor, string $newActor, ?DateTimeInterface $time = null)
    {
        $this->oldActor = Handler::getWebFinger()->canonicalize($oldActor);
        $this->newActor = Handler::getWebFinger()->canonicalize($newActor);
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
        return 'MoveIdentity';
    }

    /**
     * @api
     */
    public function getOldActor(): string
    {
        return $this->oldActor;
    }

    /**
     * @api
     */
    public function getNewActor(): string
    {
        return $this->newActor;
    }

    /** @return array<string, string> */
    #[Override]
    public function toArray(): array
    {
        $data = [
            'old-actor' => $this->oldActor,
            'new-actor' => $this->newActor,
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
        return new EncryptedMoveIdentity($output);
    }
}
