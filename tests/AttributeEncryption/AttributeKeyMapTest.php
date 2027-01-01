<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\AttributeEncryption;

use FediE2EE\PKD\Crypto\AttributeEncryption\AttributeKeyMap;
use FediE2EE\PKD\Crypto\Exceptions\CryptoException;
use FediE2EE\PKD\Crypto\SymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(AttributeKeyMap::class)]
class AttributeKeyMapTest extends TestCase
{
    /**
     * @throws CryptoException
     */
    public function testAddKey(): void
    {
        $keyMap = new AttributeKeyMap();
        $blah = str_repeat("\xff", 32);
        $keyMap->addKey('foo', new SymmetricKey($blah));
        $this->assertTrue($keyMap->hasKey('foo'));
        $this->assertFalse($keyMap->hasKey('bar'));
        $this->assertSame(['foo'], $keyMap->getAttributes());
        $got = $keyMap->getKey('foo');
        $this->assertInstanceOf(SymmetricKey::class, $got);
        $this->assertSame($blah, $got->getBytes());

        $keyMap->addRandomKey('baz');
        $this->assertTrue($keyMap->hasKey('baz'));
        $baz = $keyMap->getKey('baz');
        $this->assertNotSame($blah, $baz->getBytes());
    }

    public function testDecryptFieldsPreservesOptionalNullAndIgnoresExtensionData(): void
    {
        $keys = new AttributeKeyMap();
        $attributes = ['actor' => 'Alice', 'aux-id' => null, 'extension' => ['nested' => true]];
        $this->assertSame(['actor' => 'Alice'], $keys->decryptFields($attributes, '', ['actor'], ['aux-id']));
    }

    public function testDecryptFieldsRejectsNonStringRequiredField(): void
    {
        $this->expectException(\FediE2EE\PKD\Crypto\Exceptions\InputException::class);
        (new AttributeKeyMap())->decryptFields(['actor' => []], '', ['actor']);
    }

    public function testIsEmpty(): void
    {
        $keyMap = new AttributeKeyMap();
        $this->assertTrue($keyMap->isEmpty());

        $keyMap->addRandomKey('test');
        $this->assertFalse($keyMap->isEmpty());
    }

    public function testNumericAttributeNamesRemainStrings(): void
    {
        $keys = (new AttributeKeyMap())->addRandomKey('0')->addRandomKey('12');
        $this->assertSame(['0', '12'], $keys->getAttributes());
    }

    /**
     * @throws Throwable
     */
    public function testDecryptFieldsIncludesPresentOptionalFieldAfterUnkeyedFields(): void
    {
        $keys = (new AttributeKeyMap())->addRandomKey('aux-id');
        $cipher = $keys->getVersion()->getAttributeEncryption();
        $encrypted = $cipher->encryptAttribute('aux-id', 'profile', $keys->getKey('aux-id'), 'root');
        $attributes = ['time' => '123', 'aux-id' => Base64UrlSafe::encodeUnpadded($encrypted)];

        $this->assertSame(
            ['time' => '123', 'aux-id' => 'profile'],
            $keys->decryptFields($attributes, 'root', ['time'], ['aux-id'])
        );
    }
}
