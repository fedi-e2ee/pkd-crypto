<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\{
    ActivityPub\WebFinger,
    Enums\ProtocolVersion,
    Protocol\Actions\BurnDown,
    Revocation,
    SecretKey,
    UtilTrait
};
use JsonException as BaseJsonException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HPKE\{
    HPKE,
    HPKEException,
    KEM\DHKEM\EncapsKey,
    KEM\PQKEM\EncapsKey as PQEncapsKey,
};
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\Exception\PQCryptoCompatException;
use Random\RandomException;
use SodiumException;
use function in_array, is_null;

class Handler
{
    use UtilTrait;
    private static ?WebFinger $wf = null;
    private ProtocolVersion $version;

    public static function getWebFinger(): WebFinger
    {
        if (is_null(self::$wf)) {
            self::$wf = new WebFinger();
        }
        return self::$wf;
    }

    public static function setWebFinger(WebFinger $wf): WebFinger
    {
        self::$wf = $wf;
        return self::$wf;
    }

    public function __construct(?ProtocolVersion $version = null)
    {
        if (is_null($version)) {
            $version = ProtocolVersion::default();
        }
        $this->version = $version;
    }

    /**
     * Handle a message: Encrypt its attributes with the AttributeKeyMap, then sign it.
     * Returns a Bundle that wraps the signed message.
     *
     * @api
     *
     * @throws BundleException
     * @throws CryptoException
     * @throws InputException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public function handle(
        ProtocolMessageInterface $message,
        SecretKey $secretKey,
        AttributeKeyMap $keyMap,
        string $recentMerkleRoot = ''
    ): Bundle {
        self::assertKeyIsAllowed($secretKey, $this->version);
        ActionSchema::validateKeys($message->getAction(), $message->toArray(), $keyMap);
        if ($message instanceof Actions\RevokeKeyThirdParty) {
            $token = $message->getRevocationToken();
            (new Revocation())->verifiedIdentity($token);
            return new Bundle(
                $message->getAction(),
                [],
                '',
                '',
                new AttributeKeyMap(),
                revocationToken: $token
            );
        }
        $otp = null;
        if ($message instanceof BurnDown) {
            $otp = $message->getOTP();
        }
        if (!($message instanceof EncryptedProtocolMessageInterface)) {
            if (!in_array($message->getAction(), Parser::PLAINTEXT_ACTIONS, true)) {
                $message = $message->encrypt($keyMap, $recentMerkleRoot);
            }
        }
        $signedMessage = new SignedMessage($message, $recentMerkleRoot);
        $signature = $signedMessage->sign($secretKey);

        return new Bundle(
            $message->getAction(),
            $message->toArray(),
            $recentMerkleRoot,
            Base64UrlSafe::decodeNoPadding($signature),
            $keyMap,
            otp: $otp,
        );
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws HPKEException
     */
    public function hpkeEncrypt(
        Bundle                $bundle,
        EncapsKey|PQEncapsKey $encapsKey,
        HPKE                  $hpke,
    ): string {
        return (new HPKEAdapter($hpke))->seal(
            encapsKey: $encapsKey,
            plaintext: $bundle->toJson(),
        );
    }
}
