import assert from 'node:assert/strict';
import test from 'node:test';
import { sealObject } from '../lib/checks.mjs';
import { CaseStore } from '../lib/casebook/store.mjs';
import { Casebook } from '../lib/casebook/service.mjs';
import { Catalog } from '../lib/catalog/registry.mjs';
import { verifyDisclosure } from '../lib/disclosure/verify.mjs';
import { encodePacket } from '../lib/trace/wire.mjs';
import { catalog, demoPackets, legacy, modern, policy, trace } from '../fixtures/synthetic.mjs';

function ledger(t) {
  const store = new CaseStore(':memory:');
  t.after(() => store.close());
  const api = new Casebook(store);
  api.registerCatalog(catalog);
  return api;
}

function sealScenario(api, index) {
  const scenario = demoPackets()[index];
  api.open(scenario.name, scenario.config);
  for (const bytes of scenario.parts) {
    api.admit(scenario.name, bytes);
  }
  api.seal(scenario.name);
  return scenario.name;
}

test('全区间披露可独立核验配对调用、归属与提供者模式，且不含内部标识', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  const { manifest, seal } = api.disclosure(name, { operation: 'sign' });
  const result = verifyDisclosure(manifest, seal);
  assert.equal(result.verified, true);
  assert.equal(result.coverage.runCoverage, 'full-run-window');
  assert.equal(result.coverage.partialRun, false);
  assert.equal(result.conclusion.verdict, 'within-window-eligible');
  assert.deepEqual(result.conclusion.samples.map(sample => [sample.start, sample.end, sample.mode, sample.status]),
    [[3, 4, 'legacy', 'completed'], [7, 8, 'pqc', 'completed']]);
  assert.deepEqual(result.conclusion.tally.modes, { legacy: 1, hybrid: 0, pqc: 1 });

  const text = JSON.stringify(manifest);
  for (const secret of ['migration-provider', 'classic-provider', 'migrationSign', 'classicSign',
    'migrationVerify', 'housekeeping', 'verify']) {
    assert.equal(text.includes(secret), false, `披露档案泄露了内部标识 ${secret}`);
  }
  // 脱敏目录只含映像 ID 与 sign 符号区间，没有名称字段。
  for (const image of manifest.catalog.images) {
    assert.deepEqual(Object.keys(image).sort(), ['id', 'size', 'symbols']);
    for (const symbol of image.symbols) {
      assert.deepEqual(Object.keys(symbol).sort(), ['begin', 'end', 'mode', 'operation']);
      assert.equal(symbol.operation, 'sign');
    }
  }
  assert.deepEqual(manifest.source, {
    seal: result.sourceSeal,
    catalog: manifest.source.catalog,
    policy: manifest.source.policy
  });
});

test('每条披露记录带 Merkle 证明，重算档案摘要与独立渠道确认一致', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  const output = api.disclosure(name, { operation: 'sign' });
  const { manifest, seal } = output;
  assert.equal(sealObject(manifest), seal);
  // 发行信封与规范清单两种形态都能通过独立核验。
  assert.equal(verifyDisclosure(output, seal).verified, true);
  assert.equal(verifyDisclosure(manifest, seal).verified, true);
  for (const packet of manifest.packets) {
    assert.match(packet.merkleRoot, /^[0-9a-f]{64}$/);
    assert.match(packet.checksum, /^[0-9a-f]{64}$/);
    for (const entry of packet.records) {
      assert.ok(Array.isArray(entry.proof));
      assert.equal(entry.event.seq >= packet.first && entry.event.seq <= packet.last, true);
    }
  }
  assert.throws(() => verifyDisclosure(manifest, 'a'.repeat(64)), { code: 'wrong-seal' });
});

test('部分区间委托显式标注 partial-run，前置进程以上下文声明而非区间外记录给出', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  const { manifest, seal } = api.disclosure(name, { operation: 'sign', fromSeq: 6, toSeq: 10 });
  assert.equal(manifest.coverage.partialRun, true);
  assert.deepEqual(manifest.coverage.requested, { fromSeq: 6, toSeq: 10 });
  assert.deepEqual(manifest.context.processes.map(process => [process.pid, process.generation]),
    [[21, 1]]);
  // 该进程的映射（seq 6）落在窗口内，作为披露记录给出，因此上下文没有前置映射。
  assert.deepEqual(manifest.context.processes[0].mappings, []);
  const disclosedMap = manifest.packets.flatMap(packet => packet.records)
    .some(entry => entry.event.type === 'map' && entry.event.seq === 6);
  assert.equal(disclosedMap, true);
  // 区间外的序号 1-5 不得出现在任何披露记录中。
  const seqs = manifest.packets.flatMap(packet => packet.records.map(entry => entry.event.seq));
  assert.equal(seqs.every(seq => seq >= 6), true);
  const result = verifyDisclosure(manifest, seal);
  assert.equal(result.coverage.runCoverage, 'partial-run-window');
  assert.deepEqual(result.conclusion.samples.map(sample => [sample.start, sample.end, sample.mode]),
    [[7, 8, 'pqc']]);
});

test('回退运行在窗口内被判定 blocked，失败与取消不混入有效样本', t => {
  const api = ledger(t);
  const name = sealScenario(api, 1);
  const { manifest, seal } = api.disclosure(name, { operation: 'sign' });
  const result = verifyDisclosure(manifest, seal);
  assert.equal(result.conclusion.verdict, 'within-window-blocked');
  assert.equal(result.conclusion.tally.fallback, 2);
  assert.deepEqual(result.conclusion.tally.reasons,
    ['insufficient-accepted-samples', 'fallback-budget-exceeded']);
});

test('显式丢失保留 abandoned 样本与 trace-loss 完整性标记', t => {
  const api = ledger(t);
  const name = sealScenario(api, 2);
  const { manifest, seal } = api.disclosure(name, { operation: 'sign' });
  const result = verifyDisclosure(manifest, seal);
  assert.deepEqual(result.conclusion.integrity, ['trace-loss']);
  assert.deepEqual(result.conclusion.samples.map(sample => [sample.status, sample.outcome]),
    [['abandoned', 'records-lost'], ['completed', 'ok']]);
  assert.equal(result.conclusion.tally.abandoned, 1);
  assert.equal(result.conclusion.tally.accepted, 1);
  assert.ok(manifest.packets.some(packet => packet.records.some(entry => entry.event.type === 'loss')));
});

test('记录被调包时即使重算档案摘要，Merkle 证明仍独立拦截', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  const original = api.disclosure(name, { operation: 'sign' });
  const forged = structuredClone(original.manifest);
  forged.packets[0].records.find(entry => entry.event.type === 'enter').event.pc = '0xdeadbeef01000020';
  const forgedSeal = sealObject(forged);
  assert.notEqual(forgedSeal, original.seal);
  assert.throws(() => verifyDisclosure(forged, forgedSeal), { code: 'invalid-disclosure' });
});

test('未授权映像、区间外地址记录和多余字段均被拒绝', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  const { manifest, seal } = api.disclosure(name, { operation: 'sign' });

  const foreignImage = structuredClone(manifest);
  foreignImage.packets[0].records.find(entry => entry.event.type === 'map').event.image = 'c'.repeat(32);
  assert.throws(() => verifyDisclosure(foreignImage, sealObject(foreignImage)),
    { code: 'invalid-disclosure' });

  // 把委托窗口收窄到单条调用，再混入一条 proof 合法但落在窗口外的真实记录。
  const narrow = structuredClone(manifest);
  narrow.delegation.fromSeq = 6;
  narrow.delegation.toSeq = 10;
  narrow.coverage.requested = { fromSeq: 6, toSeq: 10 };
  const firstPacket = narrow.packets[0];
  assert.ok(firstPacket.records.some(entry => entry.event.seq < 6));
  assert.throws(() => verifyDisclosure(narrow, sealObject(narrow)), { code: 'scope-violation' });

  const extraField = structuredClone(manifest);
  extraField.unexpected = true;
  assert.throws(() => verifyDisclosure(extraField, seal), { code: 'invalid-input' });
});

test('内部复核以完整档案为基线，识别删减、改名泄露与区间错配', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  const { manifest } = api.disclosure(name, { operation: 'sign' });

  const honest = api.reviewDisclosure(name, { delegation: { operation: 'sign' }, manifest });
  assert.equal(honest.passed, true);
  assert.deepEqual(honest.findings, []);
  assert.equal(honest.inScopeCalls, 2);

  const trimmed = structuredClone(manifest);
  trimmed.packets[0].records = trimmed.packets[0].records.filter(entry => entry.event.type !== 'unmap');
  assert.equal(api.reviewDisclosure(name, { delegation: { operation: 'sign' }, manifest: trimmed }).passed, false);

  const leaky = structuredClone(manifest);
  leaky.catalog.images[0].name = 'migration-provider';
  const leakReview = api.reviewDisclosure(name, { delegation: { operation: 'sign' }, manifest: leaky });
  assert.equal(leakReview.passed, false);
  assert.ok(leakReview.findings.includes('leak:image-name'));

  const mismatched = api.reviewDisclosure(name, {
    delegation: { operation: 'sign', fromSeq: 6, toSeq: 10 }, manifest
  });
  assert.equal(mismatched.passed, false);
});

test('未封存案件不能出具披露，策略外操作和非法区间被拒绝', t => {
  const api = ledger(t);
  const openScenario = demoPackets()[0];
  api.open(openScenario.name, openScenario.config);
  for (const bytes of openScenario.parts) {
    api.admit(openScenario.name, bytes);
  }
  assert.throws(() => api.disclosure(openScenario.name, { operation: 'sign' }), { code: 'case-open' });

  const name = sealScenario(api, 1);
  assert.throws(() => api.disclosure(name, { operation: 'verify' }), { code: 'invalid-input' });
  assert.throws(() => api.disclosure(name, { operation: 'sign', fromSeq: 99 }), { code: 'invalid-input' });
  assert.throws(() => api.disclosure(name, { operation: 'sign', fromSeq: 8, toSeq: 3 }),
    { code: 'invalid-input' });
});

test('多进程部分区间通过前置映射上下文独立重放，窗口前地址不进入记录', t => {
  const api = ledger(t);
  const cat = new Catalog(catalog);
  const pc21 = '0xdeadbeef01000010';
  const pc22 = '0xdeadbeef02000010';
  const events = [
    { seq: 1, type: 'start', pid: 21, generation: 1 },
    { seq: 2, type: 'map', pid: 21, generation: 1, base: '0xdeadbeef01000000',
      size: '0x100', offset: '0x0', image: modern },
    { seq: 3, type: 'start', pid: 22, generation: 1 },
    { seq: 4, type: 'map', pid: 22, generation: 1, base: '0xdeadbeef02000000',
      size: '0x100', offset: '0x0', image: legacy },
    { seq: 5, type: 'enter', pid: 21, generation: 1, thread: 2, pc: pc21 },
    { seq: 6, type: 'leave', pid: 21, generation: 1, thread: 2, pc: pc21, outcome: 'ok' },
    { seq: 7, type: 'enter', pid: 22, generation: 1, thread: 9, pc: pc22 },
    { seq: 8, type: 'leave', pid: 22, generation: 1, thread: 9, pc: pc22, outcome: 'ok' },
    { seq: 9, type: 'stop', pid: 21, generation: 1 },
    { seq: 10, type: 'stop', pid: 22, generation: 1 },
    { seq: 11, type: 'end' }
  ];
  api.registerCatalog(catalog);
  api.open('multi', { trace, release: 'multi-1', catalog: cat.digest, policy });
  api.admit('multi', encodePacket(trace, events));
  api.seal('multi');

  const { manifest, seal } = api.disclosure('multi', { operation: 'sign', fromSeq: 5, toSeq: 11 });
  assert.deepEqual(manifest.context.processes.map(process => process.pid).sort(), [21, 22]);
  for (const process of manifest.context.processes) {
    assert.equal(process.mappings.length, 1);
    assert.equal(process.mappings[0].seq < 5, true);
  }
  const recordSeqs = manifest.packets.flatMap(packet =>
    packet.records.map(entry => entry.event.seq));
  assert.equal(recordSeqs.every(seq => seq >= 5), true);

  const result = verifyDisclosure(manifest, seal);
  assert.equal(result.coverage.runCoverage, 'partial-run-window');
  assert.deepEqual(result.conclusion.samples.map(sample => [sample.process, sample.mode, sample.status]),
    [['21/1', 'pqc', 'completed'], ['22/1', 'legacy', 'completed']]);
  assert.equal(result.conclusion.verdict, 'within-window-eligible');
});

test('委托区间内没有授权调用时拒绝出具空档案，相同输入的导出摘要确定', t => {
  const api = ledger(t);
  const name = sealScenario(api, 0);
  assert.throws(
    () => api.disclosure(name, { operation: 'sign', fromSeq: 1, toSeq: 1 }),
    { code: 'empty-disclosure' }
  );
  const first = api.disclosure(name, { operation: 'sign' });
  const second = api.disclosure(name, { operation: 'sign' });
  assert.equal(first.seal, second.seal);
});
