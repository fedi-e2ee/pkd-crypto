<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto;

use FediE2EE\PKD\Crypto\Enums\ProtocolVersion;
use FediE2EE\PKD\Crypto\Enums\Purpose;
use FediE2EE\PKD\Crypto\Enums\SigningAlgorithm;
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    HttpSignatureException,
    NotImplementedException};
use ParagonIE\ConstantTime\Base64;
use Psr\Http\Message\{
    MessageInterface,
    RequestInterface,
    ResponseInterface
};
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\Exception\PQCryptoCompatException;
use Random\RandomException;
use SodiumException;
use function abs, array_map, implode, is_null, is_numeric, preg_match, preg_match_all, preg_quote, strtolower, time;

/**
 * @api
 */
final class HttpSignature
{
    private string $label;
    private int $timeoutWindow;
    private ProtocolVersion $protocolVersion;

    /**
     * @throws HttpSignatureException
     */
    public function __construct(
        string $label = 'sig1',
        int $timeoutWindow = 300,
        ?ProtocolVersion $protocolVersion = null
    ) {
        if (is_null($protocolVersion)) {
            $protocolVersion = ProtocolVersion::default();
        }
        if ($timeoutWindow < 2 || $timeoutWindow > 86400) {
            throw new HttpSignatureException('Invalid timeout window size: ' . $timeoutWindow);
        }
        if (!preg_match('/^[a-z*][a-z0-9_.*-]*\z/', $label)) {
            throw new HttpSignatureException('Invalid signature label');
        }
        $this->label = $label;
        $this->timeoutWindow = $timeoutWindow;
        $this->protocolVersion = $protocolVersion;
    }

    /**
     * Sign an HTTP message (request or response), using RFC 9421.
     *
     * @param array<int, string> $headersToSign
     *
     * @throws CryptoException
     * @throws HttpSignatureException
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     *
     * @psalm-suppress UnusedVariable
     */
    public function sign(
        SecretKey $secretKey,
        MessageInterface $message,
        array $headersToSign = [],
        string $keyId = '',
        ?int $created = null
    ): MessageInterface {
        if (!$this->protocolVersion->isAlgorithmPermitted(
            $secretKey->getAlgo(),
            Purpose::HTTP_SIGNATURES
        )) {
            throw new CryptoException(
                'Signing algorithm ' . $secretKey->getAlgo()->value . ' is not permitted'
            );
        }
        // RFC 9421 permits an empty covered set, but an empty set authenticates
        // nothing about the message and parseSignatureInput() refuses to parse
        // "sig1=();..." -- signing with one produces a header the same class
        // cannot verify. Reject at sign time.
        if (empty($headersToSign)) {
            throw new HttpSignatureException('At least one covered component is required when signing');
        }
        if (is_null($created)) {
            // Default to the current time
            $created = time();
        }
        if (
            $this->member($message->getHeaderLine('Signature-Input')) !== null
            || $this->member($message->getHeaderLine('Signature')) !== null
        ) {
            throw new HttpSignatureException('Signature label already in use');
        }
        $signatureInput = $this->buildSignatureInput(
            $this->label,
            $headersToSign,
            $keyId,
            $created,
            $secretKey->getAlgo()
        );
        $signatureBase = $this->getSignatureBase($message, $headersToSign, $signatureInput);
        $signature = $secretKey->sign($signatureBase);
        return $message
            ->withAddedHeader('Signature-Input', $signatureInput)
            ->withAddedHeader('Signature', $this->label . '=:' . Base64::encode($signature) . ':');
    }

    /**
     * Verify an HTTP Signed message, returning false if the signature is not valid.
     *
     * @throws CryptoException
     * @throws HttpSignatureException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public function verify(
        PublicKey $publicKey,
        MessageInterface $message,
        array $requiredComponents = []
    ): bool {
        return $this->verifyInternal($publicKey, $message, false, $requiredComponents);
    }

    /**
     * @throws CryptoException
     * @throws HttpSignatureException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public function verifyBody(PublicKey $key, MessageInterface $message, array $requiredComponents = []): bool
    {
        $requiredComponents[] = 'content-digest';
        if (!$this->verifyInternal($key, $message, false, $requiredComponents)) {
            return false;
        }
        $body = $message->getBody();
        if (!$body->isSeekable()) {
            throw new HttpSignatureException('A seekable stream containing the complete body is required');
        }
        $position = $body->tell();
        try {
            $body->rewind();
            $digest = hash('sha256', $body->getContents(), true);
        } finally {
            $body->seek($position);
        }
        return hash_equals(
            'sha-256=:' . Base64::encode($digest) . ':',
            $message->getHeaderLine('Content-Digest')
        );
    }

    /**
     * Verify an HTTP Signed message, throwing an HttpSignatureException if there is no valid signature.
     * @api
     *
     * @throws CryptoException
     * @throws HttpSignatureException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public function verifyThrow(
        PublicKey $publicKey,
        MessageInterface $message
    ): bool {
        return $this->verifyInternal($publicKey, $message, true);
    }

    /**
     * Internal function for the two public verify methods.
     *
     * @throws CryptoException
     * @throws HttpSignatureException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function verifyInternal(
        PublicKey $publicKey,
        MessageInterface $message,
        bool $throwIfInvalid = false,
        array $requiredComponents = []
    ): bool {
        if (!$this->protocolVersion->isAlgorithmPermitted(
            $publicKey->getAlgo(),
            Purpose::HTTP_SIGNATURES
        )) {
            throw new CryptoException(
                'Signing algorithm ' . $publicKey->getAlgo()->value . ' is not permitted'
            );
        }
        if (!$message->hasHeader('Signature-Input')) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('HTTP header missing: Signature-Input');
            }
            return false;
        }
        if (!$message->hasHeader('Signature')) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('HTTP header missing: Signature');
            }
            return false;
        }
        $signatureInput = $this->member($message->getHeaderLine('Signature-Input'));
        if ($signatureInput === null) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('Signature extraction failed');
            }
            return false;
        }
        $signatureHeader = $message->getHeaderLine('Signature');
        ['coveredComponents' => $headersToSign, 'params' => $params] = $this->parseSignatureInput($signatureInput);
        if (array_diff($requiredComponents, $headersToSign)) {
            return false;
        }
        if (!isset($params['alg'])) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('No algorithm specified');
            }
            return false;
        }
        try {
            $alg = self::getSigningAlgFromQuotedString($params['alg']);
        } catch (HttpSignatureException $err) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('Unsupported algorithm: ' . $params['alg'], 0, $err);
            }
            return false;
        }
        if (!$this->protocolVersion->isAlgorithmPermitted($alg, Purpose::HTTP_SIGNATURES)) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('Unsupported algorithm: ' . $params['alg']);
            }
            return false;
        }
        if ($alg !== $publicKey->getAlgo()) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException(
                    'Signature algorithm does not match public key: ' . $params['alg']
                );
            }
            return false;
        }
        if (!isset($params['created']) || !is_numeric($params['created'])) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('Invalid or missing "created" parameter');
            }
            return false;
        }
        if (abs(time() - (int) $params['created']) > $this->timeoutWindow) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException('Timeout window exceeded');
            }
            return false;
        }

        // Validate all covered components are present
        foreach ($headersToSign as $component) {
            $lower = strtolower($component);
            if ($lower === '@method' || $lower === '@path') {
                if (!$message instanceof RequestInterface) {
                    if ($throwIfInvalid) {
                        throw new HttpSignatureException(
                            'Covered component "' . $lower
                            . '" requires a request message'
                        );
                    }
                    return false;
                }
                continue;
            }
            if ($lower === '@status') {
                if (!$message instanceof ResponseInterface) {
                    if ($throwIfInvalid) {
                        throw new HttpSignatureException(
                            'Covered component "@status" requires a response message'
                        );
                    }
                    return false;
                }
                continue;
            }
            if (!$message->hasHeader($lower)) {
                if ($throwIfInvalid) {
                    throw new HttpSignatureException(
                        'Covered component header missing: '
                        . $lower
                    );
                }
                return false;
            }
        }

        $signatureBase = $this->getSignatureBase(
            $message,
            $headersToSign,
            $signatureInput
        );
        $label = preg_quote($this->label, '/');
        preg_match(
            '/^' . $label . '=:([A-Za-z0-9+\/=]+):\z/',
            $this->member($signatureHeader) ?? '',
            $matches
        );
        if (!isset($matches[1])) {
            if ($throwIfInvalid) {
                throw new HttpSignatureException(
                    'Signature extraction failed (regular expression found no signature string)'
                );
            }
            return false;
        }
        $signature = Base64::decode($matches[1]);
        $valid = $publicKey->verify($signature, $signatureBase);
        if (!$valid && $throwIfInvalid) {
            throw new HttpSignatureException('Invalid signature');
        }
        return $valid;
    }

    /**
     * @throws HttpSignatureException
     */
    protected static function getSigningAlgFromQuotedString(string $algParam): SigningAlgorithm
    {
        return match ($algParam) {
            '"ed25519"' => SigningAlgorithm::ED25519,
            '"ml-dsa-44"', '"mldsa-44"', '"mldsa44"' => SigningAlgorithm::MLDSA44,
            default => throw new HttpSignatureException("Unknown algorithm: {$algParam}"),
        };
    }

    /**
     * @param MessageInterface $message
     * @param array<int, string> $headersToSign
     * @param string $signatureInput
     * @return string
     */
    private function getSignatureBase(
        MessageInterface $message,
        array $headersToSign,
        string $signatureInput
    ): string {
        $lines = [];
        foreach ($headersToSign as $header) {
            $header = strtolower($header);
            if ($header === '@method') {
                if ($message instanceof RequestInterface) {
                    $lines[] = "\"@method\": " . $message->getMethod();
                }
                continue;
            }
            if ($header === '@path') {
                if ($message instanceof RequestInterface) {
                    $lines[] = "\"@path\": " . ($message->getUri()->getPath() ?: '/');
                }
                continue;
            }
            if ($header === '@status') {
                if ($message instanceof ResponseInterface) {
                    $lines[] = "\"@status\": " . $message->getStatusCode();
                }
                continue;
            }
            if ($message->hasHeader($header)) {
                $lines[] = "\"$header\": " . $message->getHeaderLine($header);
            }
        }
        $lines[] = '"@signature-params": ' . $this->getSignatureParamsForBase($signatureInput);

        return implode("\n", $lines);
    }

    /**
     * @throws HttpSignatureException
     */
    private function member(string $header): ?string
    {
        $selected = null;
        $seen = [];
        $offset = 0;
        while ($offset < strlen($header)) {
            $matched = preg_match('/\G[ \t]*([^=, \t]+)=((?:[^",]++|"(?:[^"\\\\]++|\\\\["\\\\])*+")++)[ \t]*(,|\z)/', $header, $match, 0, $offset);
            if (!$matched) {
                throw new HttpSignatureException('Invalid signature header');
            }
            $offset += strlen($match[0]);
            $label = $match[1];
            if (isset($seen[$label])) {
                throw new HttpSignatureException('Duplicate signature label');
            }
            if ($match[3] === ',' && $offset === strlen($header)) {
                throw new HttpSignatureException('Invalid signature header');
            }
            $seen[$label] = true;
            if ($label === $this->label) {
                $selected = $label . '=' . rtrim($match[2], " \t");
            }
        }
        return $selected;
    }

    private function getSignatureParamsForBase(string $signatureInput): string
    {
        preg_match('/^[^=]+=(.*)$/', $signatureInput, $matches);
        return $matches[1] ?? '';
    }


    /**
     * @param string $label
     * @param array<int, string> $headersToSign
     * @param string $keyId
     * @param int $created
     * @return string
     *
     * @throws HttpSignatureException
     */
    private function buildSignatureInput(
        string $label,
        array $headersToSign,
        string $keyId,
        int $created,
        SigningAlgorithm $algo = SigningAlgorithm::ED25519
    ): string {
        $headersToSign = array_map('strtolower', $headersToSign);
        foreach ($headersToSign as $component) {
            if (!preg_match('/^(?:@[a-z]+|[a-z0-9!#$%&\'*+.^_\x60|~-]+)\z/', $component)) {
                throw new HttpSignatureException('Invalid component name');
            }
        }
        if (count(array_unique($headersToSign)) !== count($headersToSign)) {
            throw new HttpSignatureException('Duplicate covered component');
        }
        if (preg_match('/[^\x20-\x7e]/', $keyId)) {
            throw new HttpSignatureException('Invalid key identifier');
        }
        $keyId = addcslashes($keyId, "\\\"");
        $covered = implode(' ', array_map(fn ($h) => '"' . $h . '"', $headersToSign));
        $params = [
            'alg="' . $algo->value . '"',
            'keyid="' . $keyId . '"',
            'created=' . $created,
        ];
        return "$label=($covered);" . implode(';', $params);
    }

    /**
     * @param string $header
     * @return array{coveredComponents: list<string>, params: array<string, string>}
     * @throws HttpSignatureException
     */
    private function parseSignatureInput(string $header): array
    {
        if (!preg_match('/^([^=]+)=\(([^)]+)\)(.*)$/', $header, $matches)) {
            throw new HttpSignatureException('Invalid signature header');
        }

        $coveredComponentsStr = $matches[2];
        $paramsStr = $matches[3];

        $coveredComponents = [];
        $matched = preg_match_all(
            '/"([^"]+)"/',
            $coveredComponentsStr,
            $componentMatches
        );
        if ($matched !== false && $componentMatches[1]) {
            $coveredComponents = $componentMatches[1];
        }

        $expected = implode(' ', array_map(fn ($name) => '"' . $name . '"', $coveredComponents));
        if ($coveredComponentsStr !== $expected) {
            throw new HttpSignatureException('Invalid covered components');
        }
        if (count($coveredComponents) !== count(array_unique($coveredComponents))) {
            throw new HttpSignatureException('Duplicate covered component');
        }

        $params = [];
        $matched = preg_match_all(
            '/;([a-z][a-z0-9_.*-]*)=("(?:[^"\\\\]|\\\\["\\\\])*"|[0-9]+|[a-z][a-z0-9-]*)/',
            $paramsStr,
            $paramMatches,
            PREG_SET_ORDER
        );
        if ($matched !== false) {
            foreach ($paramMatches as $match) {
                if (isset($params[$match[1]])) {
                    throw new HttpSignatureException('Duplicate signature parameter');
                }
                $params[$match[1]] = $match[2];
            }
        }

        if (implode('', array_column($paramMatches, 0)) !== $paramsStr) {
            throw new HttpSignatureException('Invalid signature parameters');
        }
        return [
            'coveredComponents' => $coveredComponents,
            'params' => $params,
        ];
    }
}
