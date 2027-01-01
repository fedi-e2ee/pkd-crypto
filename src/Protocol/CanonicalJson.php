<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\BundleException;
use JsonException;
use stdClass;

final class CanonicalJson
{
    private const int FLAGS = JSON_THROW_ON_ERROR
        | JSON_UNESCAPED_SLASHES
        | JSON_UNESCAPED_UNICODE
        | JSON_UNESCAPED_LINE_TERMINATORS;

    /**
     * @throws BundleException
     * @throws JsonException
     */
    public static function object(string $json): stdClass
    {
        try {
            // Validate the grammar before reading the original tokens for duplicate names.
            /** @psalm-suppress UnusedFunctionCall */
            json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new BundleException('Invalid JSON string: ' . $e->getMessage(), 0, $e);
        }
        $offset = strspn($json, " \r\n\t");
        $object = self::value($json, $offset);
        if (!$object instanceof stdClass) {
            throw new BundleException('Invalid JSON string: expected object');
        }
        return $object;
    }

    /**
     * @throws BundleException
     * @throws JsonException
     */
    private static function value(string $json, int &$offset): stdClass|array|string|int|float|bool|null
    {
        $offset += strspn($json, " \r\n\t", $offset);
        $start = $offset;
        $first = $json[$offset];
        if ($first === '"') {
            return self::readString($json, $offset);
        }
        ++$offset;
        $end = match ($first) {
            '{' => '}',
            '[' => ']',
            default => null,
        };
        if ($end !== null) {
            $object = $first === '{';
            $members = [];
            $offset += strspn($json, " \r\n\t", $offset);
            while ($json[$offset] !== $end) {
                if ($object) {
                    $name = self::readString($json, $offset);
                    if (array_key_exists($name, $members)) {
                        throw new BundleException('Duplicate PKD object name');
                    }
                    if (preg_match('/[^\x00-\x7f]/', $name)) {
                        throw new BundleException('Non-ASCII PKD object name');
                    }
                    $offset += strspn($json, " \r\n\t", $offset) + 1; // colon
                    $members[$name] = self::value($json, $offset);
                } else {
                    $members[] = self::value($json, $offset);
                }
                $offset += strspn($json, " \r\n\t", $offset);
                if ($json[$offset] === ',') {
                    ++$offset;
                    $offset += strspn($json, " \r\n\t", $offset);
                }
            }
            ++$offset;
            return $object ? (object) $members : $members;
        }
        $offset += strcspn($json, ",}] \r\n\t", $offset);
        /** @var int|float|bool|null $scalar The remaining JSON tokens are numbers, booleans and null. */
        $scalar = json_decode(
            substr($json, $start, $offset - $start),
            flags: JSON_THROW_ON_ERROR
        );
        if (is_float($scalar) && !is_finite($scalar)) {
            throw new BundleException('Number outside the finite binary64 range');
        }
        return $scalar;
    }

    /**
     * Read a quoted string from the already validated JSON text.
     *
     * @throws JsonException
     */
    private static function readString(string $json, int &$offset): string
    {
        $start = $offset++;
        // Scan whole runs of ordinary bytes, skipping escaped quotes and backslashes.
        $offset += strcspn($json, '"\\', $offset);
        while ($json[$offset] === '\\') {
            $offset += 2;
            $offset += strcspn($json, '"\\', $offset);
        }
        ++$offset;
        /** @var string $value */
        $value = json_decode(
            substr($json, $start, $offset - $start),
            flags: JSON_THROW_ON_ERROR
        );
        return $value;
    }

    /**
     * @throws BundleException
     * @throws JsonException
     */
    public static function encode(mixed $value): string
    {
        if (is_array($value) && array_is_list($value)) {
            return '[' . implode(',', array_map(self::encode(...), $value)) . ']';
        }
        if ($value instanceof stdClass || is_array($value)) {
            $members = (array) $value;
            ksort($members, SORT_STRING);
            $parts = [];
            foreach ($members as $key => $member) {
                if (preg_match('/[^\x00-\x7f]/', (string) $key)) {
                    throw new BundleException('Non-ASCII PKD object name');
                }
                $parts[] = json_encode((string) $key, self::FLAGS)
                    . ':'
                    . self::encode($member);
            }
            return '{' . implode(',', $parts) . '}';
        }
        if (is_int($value) || is_float($value)) {
            return self::number((float) $value);
        }
        return json_encode($value, self::FLAGS);
    }

    /**
     * @throws JsonException
     */
    private static function number(float $value): string
    {
        if ($value == 0) {
            return '0';
        }
        $precision = ini_get('serialize_precision');
        try {
            ini_set('serialize_precision', '-1');
            $shortest = json_encode($value, JSON_THROW_ON_ERROR);
        } finally {
            ini_set('serialize_precision', $precision);
        }
        if (!str_contains($shortest, 'e')) {
            return $shortest;
        }
        [$mantissa, $exponent] = explode('e', $shortest);
        $mantissa = str_ends_with($mantissa, '.0')
            ? substr($mantissa, 0, -2)
            : $mantissa;
        $power = (int) $exponent;
        if ($power < -6 || $power >= 21) {
            return $mantissa . 'e' . $exponent;
        }
        return self::expandDecimal($mantissa, $power);
    }

    private static function expandDecimal(string $mantissa, int $power): string
    {
        $digits = str_replace(['-', '.'], '', $mantissa);
        $sign = str_starts_with($mantissa, '-') ? '-' : '';
        $decimalPosition = 1 + $power;

        if ($decimalPosition <= 0) {
            return $sign . '0.' . str_repeat('0', -$decimalPosition) . $digits;
        }
        if ($decimalPosition >= strlen($digits)) {
            return $sign . str_pad($digits, $decimalPosition, '0');
        }

        $integerPart = substr($digits, 0, $decimalPosition);
        $fractionalPart = substr($digits, $decimalPosition);
        return $sign . $integerPart . '.' . $fractionalPart;
    }
}
