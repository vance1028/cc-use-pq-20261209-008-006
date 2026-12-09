import assert from 'node:assert/strict';
import test from 'node:test';
import { leafHash, merkleProof, merkleTree, verifyMerkleProof, canonicalJSON } from '../lib/disclosure/merkle.mjs';
import { begin, end, mapping, trace } from '../fixtures/synthetic.mjs';

test('Merkle 承诺覆盖奇数叶子与单层树，证明路径独立可验', () => {
  const events = [begin(), mapping(2), end(3)];
  const leaves = events.map(leafHash);
  const tree = merkleTree(leaves);
  for (const [index, event] of events.entries()) {
    const proof = merkleProof(tree.layers, index);
    assert.equal(verifyMerkleProof(event, index, events.length, proof, tree.root), true);
  }
  const single = merkleTree([leafHash(end(1))]);
  assert.deepEqual(merkleProof(single.layers, 0), []);
  assert.equal(verifyMerkleProof(end(1), 0, 1, [], single.root), true);
});

test('改动记录、错置叶子或截断路径都会使承诺核验失败', () => {
  const events = [begin(), mapping(2), end(3)];
  const tree = merkleTree(events.map(leafHash));
  const proof = merkleProof(tree.layers, 1);
  assert.equal(verifyMerkleProof(mapping(2), 1, 3, proof, tree.root), true);
  const changed = { ...mapping(2), base: '0xdeadbeef01000080' };
  assert.equal(verifyMerkleProof(changed, 1, 3, proof, tree.root), false);
  assert.equal(verifyMerkleProof(mapping(2), 0, 3, proof, tree.root), false);
  assert.equal(verifyMerkleProof(mapping(2), 1, 3, proof.slice(0, -1), tree.root), false);
  assert.throws(() => verifyMerkleProof(mapping(2), 3, 3, proof, tree.root), { code: 'invalid-disclosure' });
});

test('规范序列化对键序不敏感，十六进制地址保持原文', () => {
  const event = { seq: 2, type: 'map', pid: 21, generation: 1, base: '0x0a', size: '0x100' };
  const reordered = { base: '0x0a', size: '0x100', seq: 2, type: 'map', pid: 21, generation: 1 };
  assert.equal(canonicalJSON(event), canonicalJSON(reordered));
  assert.notEqual(canonicalJSON({ base: '0x0a' }), canonicalJSON({ base: '0xa' }));
});
