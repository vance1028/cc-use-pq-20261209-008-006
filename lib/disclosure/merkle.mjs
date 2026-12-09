import { createHash, timingSafeEqual } from 'node:crypto';
import { requireEvidence } from '../checks.mjs';

const leafTag = Buffer.from('boreal-disclosure-leaf-v1\n');
const nodeTag = Buffer.from('boreal-disclosure-node-v1\n');

export function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJSON).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalJSON(value[key])}`).join(',')}}`;
}

function hash(tag, payload) {
  return createHash('sha256').update(tag).update(payload).digest();
}

export function leafHash(event) {
  return hash(leafTag, Buffer.from(canonicalJSON(event), 'utf8'));
}

function nodeHash(left, right) {
  return hash(nodeTag, Buffer.concat([left, right]));
}

export function merkleTree(hashedLeaves) {
  requireEvidence(hashedLeaves.length > 0, 'invalid-disclosure', '空分片不能构建记录承诺');
  const layers = [hashedLeaves.map(leaf => Buffer.from(leaf))];
  while (layers.at(-1).length > 1) {
    const current = layers.at(-1);
    const next = [];
    for (let index = 0; index < current.length; index += 2) {
      next.push(index + 1 < current.length ? nodeHash(current[index], current[index + 1]) : current[index]);
    }
    layers.push(next);
  }
  return { root: layers.at(-1)[0], layers };
}

export function merkleProof(layers, index) {
  const proof = [];
  let cursor = index;
  for (let level = 0; level < layers.length - 1; level += 1) {
    const sibling = cursor ^ 1;
    if (sibling < layers[level].length) {
      proof.push(layers[level][sibling].toString('hex'));
    }
    cursor >>= 1;
  }
  return proof;
}

export function verifyMerkleProof(event, index, leafCount, proof, root) {
  requireEvidence(Number.isSafeInteger(index) && index >= 0 && index < leafCount,
    'invalid-disclosure', '记录承诺的叶子序号超出分片范围');
  requireEvidence(Array.isArray(proof) && proof.every(value =>
    typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)),
  'invalid-disclosure', '记录承诺路径必须是十六进制摘要数组');
  let current = leafHash(event);
  let cursor = index;
  let count = leafCount;
  let step = 0;
  while (count > 1) {
    const sibling = cursor ^ 1;
    if (sibling < count) {
      const neighbor = proof[step];
      if (!neighbor) {
        return false;
      }
      const neighborBytes = Buffer.from(neighbor, 'hex');
      current = (cursor & 1) === 0 ? nodeHash(current, neighborBytes) : nodeHash(neighborBytes, current);
      step += 1;
    }
    cursor >>= 1;
    count = (count + 1) >> 1;
  }
  return step === proof.length && root.length === 32 && timingSafeEqual(current, root);
}
