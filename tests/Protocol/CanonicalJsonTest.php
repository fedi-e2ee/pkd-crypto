<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use FediE2EE\PKD\Crypto\Exceptions\BundleException;
use FediE2EE\PKD\Crypto\Protocol\CanonicalJson;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider,
    TestWith
};
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use Throwable;

#[CoversClass(CanonicalJson::class)]
class CanonicalJsonTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function testEscapedQuoteOrBackslashAtEndOfString(): void
    {
        $object = CanonicalJson::object('{"id":"x\"","path":"dir\\\\"}');
        $this->assertSame('x"', $object->id);
        $this->assertSame('dir\\', $object->path);
    }

    /**
     * @throws Throwable
     */
    public function testNestedValuesRetainTheirJsonTypesAndCanonicalOrder(): void
    {
        $object = CanonicalJson::object(<<<'JSON'
            {
                "z" : [ [0], true, null, { "b": "é/\"x\", y", "a": -0.0 } ],
                "a": { "1": [], "0": {} }
            }
            JSON);

        $this->assertSame(
            '{"a":{"0":{},"1":[]},"z":[[0],true,null,{"a":0,"b":"é/\"x\", y"}]}',
            CanonicalJson::encode($object)
        );
    }

    /**
     * @throws Throwable
     */
    public function testEscapedAsciiControlCharacterInMemberName(): void
    {
        $json = '{"\u0000name":12}';
        $this->assertSame($json, CanonicalJson::encode(CanonicalJson::object($json)));
    }

    /**
     * @throws Throwable
     */
    public function testNumbersUseShortestDecimalInsideExponentBoundaries(): void
    {
        $this->assertSame(
            '[1e-7,0.000001,-0.00000125,100000000000000000000,1e+21]',
            CanonicalJson::encode([1e-7, 1e-6, -1.25e-6, 1e20, 1e21])
        );
    }

    #[TestWith(['1.25', -1, '0.125'])]
    #[TestWith(['-1.25', 0, '-1.25'])]
    #[TestWith(['1.25', 1, '12.5'])]
    #[TestWith(['1.25', 2, '125'])]
    public function testDecimalPointAtAndBetweenDigitBoundaries(string $mantissa, int $power, string $expected): void
    {
        // PHP normally emits these inputs directly as decimals, bypassing expansion.
        $expand = new ReflectionMethod(CanonicalJson::class, 'expandDecimal');
        $this->assertSame($expected, $expand->invoke(null, $mantissa, $power));
    }

    public static function invalidObjects(): array
    {
        return [
            'trailing data' => ['{} {}', 'Invalid JSON string'],
            'array at root' => ['[]', 'expected object'],
            'escaped duplicate in array' => ['{"a":[{"x":null,"\u0078":1}]}', 'Duplicate PKD object name'],
            'non-ASCII name' => ['{"\u00e9":1}', 'Non-ASCII PKD object name'],
            'overflow' => ['{"n":1e400}', 'Number outside the finite binary64 range'],
        ];
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('invalidObjects')]
    public function testRejectsInvalidObjects(string $json, string $reason): void
    {
        $this->expectException(BundleException::class);
        $this->expectExceptionCode(0);
        $this->expectExceptionMessageIsOrContains($reason);
        CanonicalJson::object($json);
    }

    /**
     * @throws Throwable
     */
    public function testNumberEncodingRestoresCallerPrecisionEvenOnError(): void
    {
        $previous = ini_set('serialize_precision', '3');
        try {
            $this->assertSame('1.23456789', CanonicalJson::encode(1.23456789));
            $this->assertSame('3', ini_get('serialize_precision'));

            $this->expectException(\JsonException::class);
            CanonicalJson::encode(INF);
        } finally {
            $precision = ini_set('serialize_precision', $previous);
            $this->assertSame('3', $precision);
        }
    }
}
