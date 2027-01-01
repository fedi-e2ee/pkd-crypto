<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Merkle;

use FediE2EE\PKD\Crypto\Enums\ProtocolVersion;
use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    JsonException
};
use FediE2EE\PKD\Crypto\Merkle\{
    ConsistencyProof,
    InclusionProof,
    Tree
};
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    TestWith
};
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(InclusionProof::class)]
#[CoversClass(ConsistencyProof::class)]
#[CoversClass(ProtocolVersion::class)]
class ProofTest extends TestCase
{
    /**
     * @throws Throwable
     */
    public function testInclusionProofUsesRawEntryAndAuthenticatedHead(): void
    {
        $entry = str_repeat('a', 2484);
        $tree = new Tree(['first', $entry, 'third']);
        $siblings = [$tree->hashLeaf('first'), $tree->hashLeaf('third')];
        $path = array_map(Base64UrlSafe::encodeUnpadded(...), $siblings);
        $proof = InclusionProof::fromV1Fields('1', $path);
        $this->assertSame(1, $proof->index);
        $this->assertSame($siblings, $proof->proof);
        $this->assertSame(['index' => 1, 'proof' => $path], $proof->jsonSerialize());
        $this->assertEquals($proof, InclusionProof::fromString(json_encode($proof, JSON_THROW_ON_ERROR)));

        $this->assertTrue($proof->verifyEntry($entry, 3, $tree->getRoot()));
        $this->assertFalse($proof->verifyEntry($entry, 2, $tree->getRoot()));
        $this->assertFalse($proof->verifyEntry(str_repeat('b', 2484), 3, $tree->getRoot()));
    }

    /**
     * @throws Throwable
     */
    public function testVerifyEntryRequiresTheV1LengthAndAListOfNodes(): void
    {
        $tree = new Tree(['short']);
        $this->assertFalse((new InclusionProof(0, []))->verifyEntry('short', 1, $tree->getRoot()));

        $entry = str_repeat('a', 2484);
        $tree->addLeaf($entry);
        $proof = new InclusionProof(1, [1 => $tree->hashLeaf('short')]);
        $this->assertFalse($proof->verifyEntry($entry, 2, $tree->getRoot()));
    }

    /**
     * @throws Throwable
     */
    public function testConsistencyProofRoundTripVerifiesBothRoots(): void
    {
        $tree = new Tree(['first']);
        $oldRoot = $tree->getRoot();
        $tree->addLeaf('second');
        $tree->addLeaf('third');
        $nodes = [$tree->hashLeaf('second'), $tree->hashLeaf('third')];
        $path = array_map(Base64UrlSafe::encodeUnpadded(...), $nodes);
        $proof = ConsistencyProof::fromString(json_encode($path, JSON_THROW_ON_ERROR));

        $this->assertSame($nodes, $proof->proof);
        $this->assertSame($path, $proof->jsonSerialize());
        $this->assertTrue($proof->verifyV1(1, $oldRoot, 3, $tree->getRoot()));
        $this->assertFalse($proof->verifyV1(1, $nodes[0], 3, $tree->getRoot()));
        $this->assertFalse($proof->verifyV1(1, $oldRoot, 3, $oldRoot));
    }

    /**
     * @throws Throwable
     */
    #[TestWith([[1 => 'AQ'], 'Expected a list'])]
    #[TestWith([[1], 'Expected a string'])]
    #[TestWith([['AQ'], 'Invalid Merkle digest length'])]
    public function testDecodeMerklePathRejectsMalformedNodes(array $path, string $reason): void
    {
        $this->expectException(InputException::class);
        $this->expectExceptionMessage($reason);
        ProtocolVersion::V1->decodeMerklePath($path);
    }

    /**
     * @throws Throwable
     */
    #[TestWith([InclusionProof::class, '[]', 'Invalid JSON'])]
    #[TestWith([InclusionProof::class, '{"index":"0","proof":[]}', 'Expected an integer leaf index'])]
    #[TestWith([InclusionProof::class, '{"index":0,"proof":{}}', 'Expected an array of proof nodes'])]
    #[TestWith([InclusionProof::class, '{"index":0,"proof":[1]}', 'Expected a string proof node'])]
    #[TestWith([ConsistencyProof::class, 'null', 'Invalid JSON'])]
    #[TestWith([ConsistencyProof::class, '[1]', 'Expected a string proof node'])]
    public function testFromStringRejectsMalformedProofs(string $class, string $json, string $reason): void
    {
        $this->expectException(JsonException::class);
        $this->expectExceptionMessage($reason);
        $class::fromString($json);
    }
}
