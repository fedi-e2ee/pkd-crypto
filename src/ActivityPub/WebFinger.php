<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\ActivityPub;

use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    JsonException,
    NetworkException
};
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\Certainty\{
    Exception\CertaintyException,
    Fetch,
    RemoteFetch
};
use SodiumException;
use function array_key_exists,
    dirname,
    extension_loaded,
    filter_var,
    http_build_query,
    is_array,
    is_null,
    is_object,
    json_decode,
    json_last_error_msg,
    ltrim,
    parse_url,
    preg_match,
    property_exists,
    str_contains,
    strlen,
    strpos,
    substr;

class WebFinger
{
    protected Client $http;
    protected Fetch $caCertFetcher;
    /** @var array<string, string> */
    protected array $webFingerCache = [];

    /**
     * @throws CertaintyException
     * @throws SodiumException
     */
    public function __construct(?Client $client = null, ?Fetch $caCertFetcher = null)
    {
        if (is_null($caCertFetcher)) {
            $caCertFetcher = new RemoteFetch(
                dirname(__DIR__, 2) . '/cache'
            );
        }
        $this->caCertFetcher = $caCertFetcher;
        if (is_null($client)) {
            $client = new Client([
                'headers' => [
                    'Accept' => 'application/jrd+json'
                ],
                'verify' => $this->caCertFetcher->getLatestBundle()->getFilePath(),
                'timeout' => 10.0,
                'connect_timeout' => 5.0
            ]);
        }
        $this->http = $client;
    }

    public function getCaCertFetcher(): Fetch
    {
        return $this->caCertFetcher;
    }

    /**
     * @return array{username: string, domain: string}
     * @throws InputException
     */
    private function parseActorHandle(string $actorUsernameOrUrl): array
    {
        $actorUsernameOrUrl = ltrim($actorUsernameOrUrl, '@');
        $separator = strpos($actorUsernameOrUrl, '@');
        if ($separator === false) {
            throw new InputException('Actor handle must contain exactly one @');
        }
        if (strpos($actorUsernameOrUrl, '@', $separator + 1) !== false) {
            throw new InputException('Parse error: domain contains @');
        }

        $username = substr($actorUsernameOrUrl, 0, $separator);
        $domain = substr($actorUsernameOrUrl, $separator + 1);
        if ($username === '' || $domain === '') {
            throw new InputException('Invalid actor handle format: empty components');
        }
        if (str_contains($username, '://')) {
            throw new InputException('Parse error: username contains ://');
        }

        return [
            'username' => $username,
            'domain' => $domain,
        ];
    }

    /**
     * @throws InputException
     * @throws NetworkException
     */
    private function canonicalizeActorUrl(string $url): ?string
    {
        if (!preg_match('#^https?://#i', $url, $m)) {
            return null;
        }
        if (!filter_var($url, FILTER_VALIDATE_URL) || preg_match('/%(?![0-9A-Fa-f]{2})/', $url)) {
            throw new NetworkException('Invalid URL provided');
        }
        if (parse_url($url, PHP_URL_USER) !== null) {
            throw new InputException('Actor URL must not contain user information');
        }
        $remainder = substr($url, strlen($m[0]));
        if (str_contains($remainder, '://')) {
            throw new InputException('Parse error: URL contains :// after domain');
        }
        return 'https://' . $remainder;
    }

    /**
     * Canonicalize an ActivityPub user handle (@user@domain or user@domain) into the Actor ID
     * (e.g., https://domain/users/username)
     *
     * @api
     * @throws InputException
     * @throws NetworkException
     * @throws GuzzleException
     * @throws JsonException
     */
    public function canonicalize(string $actorUsernameOrUrl): string
    {
        if (array_key_exists($actorUsernameOrUrl, $this->webFingerCache)) {
            return $this->webFingerCache[$actorUsernameOrUrl];
        }
        $url = $this->canonicalizeActorUrl($actorUsernameOrUrl);
        if (!is_null($url)) {
            return $url;
        }
        ['username' => $username, 'domain' => $domain] = $this->parseActorHandle($actorUsernameOrUrl);

        // Optional: Support internationalized domain names
        if (extension_loaded('intl')) {
            $asciiDomain = idn_to_ascii($domain);
            $domain = $asciiDomain !== false ? $asciiDomain : $domain;
        }
        $url = 'https://' . $domain . '/.well-known/webfinger?' . http_build_query([
            'resource' => 'acct:' . $username . '@' . $domain
        ]);
        $response = $this->http->get($url);
        $body = (string) $response->getBody();
        $data = json_decode($body);
        if (!is_object($data)) {
            throw new JsonException('Invalid JSON in WebFinger response:' . json_last_error_msg());
        }
        if (!property_exists($data, 'links') || !is_array($data->links)) {
            throw new NetworkException('WebFinger response missing "links" array');
        }
        foreach ($data->links as $link) {
            if (!$link instanceof \stdClass) {
                continue;
            }
            if (($link->rel ?? null) !== 'self') {
                continue;
            }
            if (($link->type ?? null) !== 'application/activity+json') {
                continue;
            }
            $href = $link->href ?? null;
            if (!is_string($href)) {
                continue;
            }
            try {
                $actorUrl = $this->canonicalizeActorUrl($href);
            } catch (InputException|NetworkException) {
                continue;
            }
            if (is_null($actorUrl)) {
                continue;
            }
            $this->webFingerCache[$actorUsernameOrUrl] = $actorUrl;
            return $actorUrl;
        }
        throw new NetworkException('No canonical URL found for ' . $actorUsernameOrUrl);
    }

    public function clearWebFingerCache(): void
    {
        $this->webFingerCache = [];
    }
}
