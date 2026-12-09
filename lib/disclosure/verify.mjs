import { fields, hexId, identifier, list, requireEvidence, sealObject } from '../checks.mjs';
import { verifyMerkleProof } from './merkle.mjs';

const validOutcomes = new Set(['ok', 'error', 'cancelled']);
const validEventTypes = new Set(['start', 'stop', 'map', 'unmap', 'enter', 'leave', 'loss', 'end']);
const maxDepth = 256;

function validateStructure(input) {
  fields(input, [
    'version', 'kind', 'case', 'trace', 'scope', 'source', 'delegation',
    'context', 'catalog', 'policy', 'coverage', 'packets'
  ], '委托披露档案');
  requireEvidence(input.version === 1 && input.kind === 'boreal-scoped-disclosure',
    'invalid-disclosure', '不支持的委托披露档案版本或类型');
  identifier(input.case, '档案案件名');
  hexId(input.trace, '档案追踪标识');
  fields(input.scope, ['operation'], '档案范围');
  fields(input.source, ['seal', 'catalog', 'policy'], '来源封存');
  hexId(input.source.seal, '来源封存摘要', 64);
  hexId(input.source.catalog, '来源目录摘要', 64);
  hexId(input.source.policy, '来源策略摘要', 64);
  fields(input.delegation, ['operation', 'fromSeq', 'toSeq'], '委托区间');
  identifier(input.delegation.operation, '委托操作');
  requireEvidence(input.scope.operation === input.delegation.operation, 'invalid-disclosure',
    '档案范围与委托操作不一致');
  fields(input.context, ['processes'], '窗口前置上下文');
  requireEvidence(Array.isArray(input.context.processes), 'invalid-disclosure',
    '窗口前置进程必须是数组');
  for (const process of input.context.processes) {
    fields(process, ['pid', 'generation', 'mappings'], '前置进程');
    requireEvidence(Number.isSafeInteger(process.pid) && process.pid > 0 &&
      Number.isSafeInteger(process.generation) && process.generation > 0,
    'invalid-disclosure', '前置进程标识必须是正整数');
    requireEvidence(Array.isArray(process.mappings), 'invalid-disclosure', '前置映射必须是数组');
    for (const mapping of process.mappings) {
      fields(mapping, ['seq', 'base', 'size', 'offset', 'image'], '前置映射');
      requireEvidence(Number.isSafeInteger(mapping.seq) && mapping.seq > 0 &&
        mapping.seq < input.delegation.fromSeq,
      'invalid-disclosure', '前置映射必须来自委托区间之前');
      for (const key of ['base', 'size', 'offset']) {
        requireEvidence(/^0x[0-9a-f]{1,16}$/.test(mapping[key]), 'invalid-disclosure',
          `前置映射 ${key} 必须是十六进制字符串`);
      }
      hexId(mapping.image, '前置映射映像');
    }
  }
  fields(input.coverage, ['requested', 'disclosed', 'trace', 'partialRun', 'packetCount'], '覆盖范围');
  fields(input.coverage.requested, ['fromSeq', 'toSeq'], '委托请求区间');
  fields(input.coverage.disclosed, ['firstSeq', 'lastSeq'], '实际披露区间');
  fields(input.coverage.trace, ['terminalSeq', 'through'], '运行终止信息');
  requireEvidence(input.coverage.requested.fromSeq === input.delegation.fromSeq &&
    input.coverage.requested.toSeq === input.delegation.toSeq, 'invalid-disclosure',
    '覆盖范围与委托区间不一致');
  requireEvidence(typeof input.coverage.partialRun === 'boolean', 'invalid-disclosure',
    '部分运行标志必须是布尔值');
}

function validateRedactedCatalog(catalog) {
  fields(catalog, ['version', 'images'], '脱敏目录');
  requireEvidence(catalog.version === 1, 'invalid-disclosure', '不支持的脱敏目录版本');
  const images = list(catalog.images, '脱敏映像', 1024);
  const byId = new Map();
  for (const image of images) {
    fields(image, ['id', 'size', 'symbols'], '脱敏映像');
    hexId(image.id, '映像构建 ID');
    requireEvidence(/^0x[0-9a-f]{1,16}$/.test(image.size), 'invalid-disclosure', '映像大小必须是十六进制字符串');
    const symbols = list(image.symbols, '脱敏符号', 8192);
    requireEvidence(symbols.length > 0, 'invalid-disclosure', '脱敏映像必须包含委托操作符号');
    for (const symbol of symbols) {
      fields(symbol, ['begin', 'end', 'operation', 'mode'], '脱敏符号');
      requireEvidence(/^0x[0-9a-f]{1,16}$/.test(symbol.begin) && /^0x[0-9a-f]{1,16}$/.test(symbol.end),
        'invalid-disclosure', '符号区间必须是十六进制字符串');
      requireEvidence(BigInt(symbol.end) > BigInt(symbol.begin), 'invalid-disclosure', '符号区间方向错误');
    }
    requireEvidence(!byId.has(image.id), 'invalid-disclosure', '脱敏目录存在重复映像');
    byId.set(image.id, {
      ...image,
      sizeValue: BigInt(image.size),
      symbols: symbols.map(symbol => ({
        ...symbol, beginValue: BigInt(symbol.begin), endValue: BigInt(symbol.end)
      }))
    });
  }
  return byId;
}

function validateRedactedPolicy(policy, operation) {
  fields(policy, ['version', 'name', 'operation'], '脱敏策略');
  requireEvidence(policy.version === 1, 'invalid-disclosure', '不支持的脱敏策略版本');
  identifier(policy.name, '策略名称');
  fields(policy.operation, ['name', 'acceptedModes', 'minimum', 'maxFallback', 'maxErrors'], '委托操作规则');
  requireEvidence(policy.operation.name === operation, 'invalid-disclosure',
    '脱敏策略规则与委托操作不一致');
  const rule = policy.operation;
  requireEvidence(Array.isArray(rule.acceptedModes) && rule.acceptedModes.length > 0 &&
    new Set(rule.acceptedModes).size === rule.acceptedModes.length &&
    rule.acceptedModes.every(mode => ['legacy', 'hybrid', 'pqc'].includes(mode)),
  'invalid-disclosure', '接受模式集合非法');
  for (const key of ['minimum', 'maxFallback', 'maxErrors']) {
    requireEvidence(Number.isSafeInteger(rule[key]) && rule[key] >= 0, 'invalid-disclosure',
      `策略额度 ${key} 必须是非负整数`);
  }
  return rule;
}

function validatePackets(input, catalogImages) {
  const packets = list(input.packets, '披露分片', 512);
  requireEvidence(packets.length > 0, 'invalid-disclosure', '委托披露档案没有分片');
  let previousLast = 0;
  const globalOrder = [];
  for (const packet of packets) {
    fields(packet, ['first', 'last', 'checksum', 'recordCount', 'merkleRoot', 'terminal', 'records'],
      '披露分片');
    requireEvidence(Number.isSafeInteger(packet.first) && Number.isSafeInteger(packet.last) &&
      packet.first >= 1 && packet.last >= packet.first && packet.first > previousLast,
    'invalid-disclosure', '披露分片序号区间非法或乱序');
    hexId(packet.checksum, '分片原始校验和', 64);
    hexId(packet.merkleRoot, '分片记录承诺根', 64);
    requireEvidence(Number.isSafeInteger(packet.recordCount) &&
      packet.records.length <= packet.recordCount, 'invalid-disclosure', '分片记录数声明非法');
    requireEvidence(typeof packet.terminal === 'boolean', 'invalid-disclosure', '终止标志必须是布尔值');
    const records = list(packet.records, '分片记录', packet.recordCount);
    let previousIndex = -1;
    for (const entry of records) {
      fields(entry, ['index', 'event', 'proof'], '披露记录');
      requireEvidence(Number.isSafeInteger(entry.index) && entry.index > previousIndex &&
        entry.index < packet.recordCount, 'invalid-disclosure', '记录叶子序号非法或乱序');
      previousIndex = entry.index;
      requireEvidence(entry.event && typeof entry.event === 'object' &&
        entry.event.seq >= packet.first && entry.event.seq <= packet.last,
      'invalid-disclosure', '记录序号超出分片区间');
      requireEvidence(verifyMerkleProof(
        entry.event, entry.index, packet.recordCount, entry.proof, Buffer.from(packet.merkleRoot, 'hex')),
      'invalid-disclosure', '记录承诺路径核验失败，记录可能被调包');
      requireEvidence(validEventTypes.has(entry.event.type), 'invalid-disclosure',
        `未知记录类型 ${entry.event.type}`);
      globalOrder.push({ packet, event: entry.event });
      if (entry.event.type === 'map') {
        requireEvidence(catalogImages.has(entry.event.image), 'scope-violation',
          '档案包含未授权映像的映射，超出委托范围');
      }
    }
    previousLast = packet.last;
  }
  let expected = globalOrder[0].event.seq;
  for (const { event } of globalOrder) {
    requireEvidence(event.seq >= expected, 'invalid-disclosure', '披露记录全局序号倒退');
    expected = event.type === 'loss' ? event.through + 1 : event.seq + 1;
  }
  return { packets, globalOrder };
}

class ScopedReplay {
  #images;
  #active = new Map();
  #lastGeneration = new Map();
  #stacks = new Map();
  #samples = [];
  #issues = [];
  #losses = [];
  #sawEnd = false;

  constructor(images, contextProcesses = []) {
    this.#images = images;
    // 部分区间委托：窗口开始前已在运行的进程，按封存档案的上下文声明预置。
    for (const process of contextProcesses) {
      const regions = process.mappings.map(mapping => {
        requireEvidence(images.has(mapping.image), 'scope-violation',
          '前置上下文引用了未授权映像，超出委托范围');
        const image = images.get(mapping.image);
        const base = BigInt(mapping.base);
        const size = BigInt(mapping.size);
        const offset = BigInt(mapping.offset);
        requireEvidence(base + size <= (1n << 64n) && offset + size <= image.sizeValue,
          'invalid-disclosure', '前置映射超出映像或地址空间边界');
        return { base, end: base + size, offset, image: mapping.image, mapSeq: mapping.seq };
      });
      regions.sort((a, b) => (a.base < b.base ? -1 : 1));
      for (let index = 1; index < regions.length; index += 1) {
        requireEvidence(regions[index - 1].end <= regions[index].base,
          'invalid-disclosure', '前置映射区间交叠');
      }
      this.#active.set(process.pid, {
        generation: process.generation,
        key: `${process.pid}/${process.generation}`,
        regions
      });
      this.#lastGeneration.set(process.pid, process.generation);
    }
  }

  #issue(event, code) {
    this.#issues.push({ seq: event.seq, code });
  }

  #key(event) {
    return `${event.pid}/${event.generation}`;
  }

  #start(event) {
    if (this.#active.has(event.pid) ||
      event.generation <= (this.#lastGeneration.get(event.pid) ?? 0)) {
      this.#issue(event, 'process-already-active');
      return;
    }
    this.#active.set(event.pid, { generation: event.generation, key: this.#key(event), regions: [] });
    this.#lastGeneration.set(event.pid, event.generation);
  }

  #stop(event) {
    const current = this.#active.get(event.pid);
    if (!current || current.generation !== event.generation) {
      this.#issue(event, 'unknown-process');
      return;
    }
    this.#active.delete(event.pid);
    for (const [key, stack] of [...this.#stacks]) {
      if (key.startsWith(`${current.key}:`)) {
        for (const frame of stack.splice(0)) {
          this.#samples.push(this.#abandon(frame, event.seq, 'process-stopped'));
        }
        this.#stacks.delete(key);
      }
    }
  }

  #map(event) {
    const current = this.#active.get(event.pid);
    if (!current || current.generation !== event.generation) {
      this.#issue(event, 'unknown-process');
      return;
    }
    const image = this.#images.get(event.image);
    const base = BigInt(event.base);
    const size = BigInt(event.size);
    const offset = BigInt(event.offset);
    if (!image || base + size > (1n << 64n) || offset + size > image.sizeValue) {
      this.#issue(event, 'mapping-outside-image');
      return;
    }
    const region = { base, end: base + size, offset, image: event.image, mapSeq: event.seq };
    if (current.regions.some(item => base < item.end && item.base < region.end)) {
      this.#issue(event, 'mapping-overlap');
      return;
    }
    current.regions.push(region);
    current.regions.sort((a, b) => a.base < b.base ? -1 : 1);
  }

  #unmap(event) {
    const current = this.#active.get(event.pid);
    if (!current || current.generation !== event.generation) {
      this.#issue(event, 'unknown-process');
      return;
    }
    const index = current.regions.findIndex(region => region.base === BigInt(event.base));
    if (index < 0) {
      this.#issue(event, 'mapping-not-found');
      return;
    }
    const [region] = current.regions.splice(index, 1);
    for (const [key, stack] of this.#stacks) {
      if (!key.startsWith(`${current.key}:`)) {
        continue;
      }
      for (const frame of stack) {
        if (frame.valid && frame.attribution.mapSeq === region.mapSeq) {
          this.#samples.push(this.#abandon(frame, event.seq, 'mapping-unloaded'));
          frame.valid = false;
        }
      }
    }
  }

  #resolve(event) {
    const current = this.#active.get(event.pid);
    if (!current || current.generation !== event.generation) {
      return { kind: 'unknown-process' };
    }
    const pc = BigInt(event.pc);
    const region = [...current.regions].reverse().find(item => pc >= item.base && pc < item.end);
    if (!region) {
      return { kind: 'unmapped-pc' };
    }
    const offset = pc - region.base + region.offset;
    const image = this.#images.get(region.image);
    const symbol = image.symbols.find(item => offset >= item.beginValue && offset < item.endValue);
    if (!symbol) {
      return { kind: 'unknown-symbol' };
    }
    return {
      kind: 'symbol',
      image: region.image,
      symbolBegin: symbol.begin,
      operation: symbol.operation,
      mode: symbol.mode,
      mapSeq: region.mapSeq,
      pc: event.pc
    };
  }

  #stack(event, create = false) {
    const current = this.#active.get(event.pid);
    const key = `${current?.key ?? this.#key(event)}:${event.thread}`;
    let stack = this.#stacks.get(key);
    if (!stack && create) {
      stack = [];
      this.#stacks.set(key, stack);
    }
    return stack;
  }

  #abandon(frame, seq, reason) {
    return {
      start: frame.seq, end: seq, mapping: frame.attribution.mapSeq,
      process: frame.process, thread: frame.thread, image: frame.attribution.image,
      mode: frame.attribution.mode, status: 'abandoned', outcome: reason
    };
  }

  #enter(event) {
    const attribution = this.#resolve(event);
    if (attribution.kind !== 'symbol') {
      this.#issue(event, attribution.kind);
      return;
    }
    requireEvidence(attribution.operation !== null, 'scope-violation',
      '档案包含委托操作之外的调用记录');
    const stack = this.#stack(event, true);
    if (stack.length >= maxDepth) {
      this.#issue(event, 'stack-limit');
      for (const frame of stack.splice(0)) {
        this.#samples.push(this.#abandon(frame, event.seq, 'stack-limit'));
      }
      return;
    }
    stack.push({
      seq: event.seq, thread: event.thread, process: this.#key(event),
      attribution: { ...attribution }, valid: true
    });
  }

  #leave(event) {
    if (!validOutcomes.has(event.outcome)) {
      this.#issue(event, 'unknown-outcome');
      return;
    }
    const current = this.#active.get(event.pid);
    if (!current || current.generation !== event.generation) {
      this.#issue(event, 'unknown-process');
      return;
    }
    const stack = this.#stack(event);
    if (!stack?.length) {
      this.#issue(event, 'orphan-return');
      return;
    }
    const frame = stack.pop();
    const attribution = this.#resolve(event);
    if (attribution.kind !== 'symbol' ||
      attribution.image !== frame.attribution.image ||
      BigInt(attribution.symbolBegin) !== BigInt(frame.attribution.symbolBegin) ||
      attribution.mapSeq !== frame.attribution.mapSeq) {
      this.#samples.push(this.#abandon(frame, event.seq, 'unmatched-return'));
      this.#issue(event, 'unmatched-return');
      return;
    }
    this.#samples.push({
      start: frame.seq, end: event.seq, mapping: frame.attribution.mapSeq,
      process: frame.process, thread: frame.thread, image: frame.attribution.image,
      mode: frame.attribution.mode,
      status: frame.valid ? 'completed' : 'abandoned',
      outcome: frame.valid ? event.outcome : 'invalidated-return'
    });
  }

  #loss(event) {
    this.#losses.push({ first: event.seq, last: event.through });
    for (const [key, stack] of this.#stacks) {
      for (const frame of stack.splice(0)) {
        this.#samples.push(this.#abandon(frame, event.seq, 'records-lost'));
      }
      this.#stacks.delete(key);
    }
    // 丢失后旧代际全部失效，新上下文必须由后续 start 重建。
    this.#active.clear();
    this.#lastGeneration.clear();
  }

  #end(event) {
    for (const [key, stack] of this.#stacks) {
      for (const frame of stack.splice(0)) {
        this.#samples.push(this.#abandon(frame, event.seq, 'trace-ended'));
      }
      this.#stacks.delete(key);
    }
    this.#sawEnd = true;
  }

  run(globalOrder) {
    for (const { event } of globalOrder) {
      switch (event.type) {
        case 'start': this.#start(event); break;
        case 'stop': this.#stop(event); break;
        case 'map': this.#map(event); break;
        case 'unmap': this.#unmap(event); break;
        case 'enter': this.#enter(event); break;
        case 'leave': this.#leave(event); break;
        case 'loss': this.#loss(event); break;
        case 'end': this.#end(event); break;
        default:
          requireEvidence(false, 'invalid-disclosure', `未知记录类型 ${event.type}`);
      }
    }
    return {
      samples: this.#samples.sort((a, b) => a.start - b.start),
      issues: this.#issues,
      losses: this.#losses,
      complete: this.#sawEnd
    };
  }
}

function unwrapEnvelope(envelope, expectedSeal) {
  fields(envelope, ['version', 'seal', 'case', 'operation', 'coverage', 'manifest'], '披露导出信封');
  hexId(envelope.seal, '信封披露摘要', 64);
  requireEvidence(envelope.seal === expectedSeal, 'wrong-seal',
    '导出信封摘要与独立渠道的委托确认不一致');
  requireEvidence(envelope.manifest && typeof envelope.manifest === 'object',
    'invalid-disclosure', '信封中的清单必须是对象');
  return envelope.manifest;
}

function tallySamples(rule, samples) {
  const tally = {
    accepted: 0, fallback: 0, errors: 0, cancelled: 0, abandoned: 0,
    modes: { legacy: 0, hybrid: 0, pqc: 0 }
  };
  for (const sample of samples) {
    if (sample.status !== 'completed') {
      tally.abandoned += 1;
      continue;
    }
    if (sample.outcome === 'cancelled') {
      tally.cancelled += 1;
      continue;
    }
    if (sample.outcome === 'error') {
      tally.errors += 1;
      continue;
    }
    if (rule.acceptedModes.includes(sample.mode)) {
      tally.accepted += 1;
    } else {
      tally.fallback += 1;
    }
    tally.modes[sample.mode] += 1;
  }
  const reasons = [];
  if (tally.accepted < rule.minimum) {
    reasons.push('insufficient-accepted-samples');
  }
  if (tally.fallback > rule.maxFallback) {
    reasons.push('fallback-budget-exceeded');
  }
  if (tally.errors > rule.maxErrors) {
    reasons.push('error-budget-exceeded');
  }
  return { ...tally, reasons, meetsPolicy: reasons.length === 0 };
}

export function verifyDisclosure(rawInput, expectedSeal) {
  hexId(expectedSeal, '预期披露档案摘要', 64);
  // 发行方导出信封 { seal, manifest }，审核方也可直接收到规范清单；两种形态都接受。
  const input = rawInput && typeof rawInput === 'object' && 'manifest' in rawInput
    ? unwrapEnvelope(rawInput, expectedSeal)
    : rawInput;
  validateStructure(input);
  requireEvidence(sealObject(input) === expectedSeal, 'wrong-seal',
    '披露档案摘要与独立渠道的委托确认不一致，档案可能被替换');
  const catalogImages = validateRedactedCatalog(input.catalog);
  const rule = validateRedactedPolicy(input.policy, input.delegation.operation);
  const { packets, globalOrder } = validatePackets(input, catalogImages);

  // 最小披露：任何携带程序地址或映像标识的记录都必须落在委托区间内。
  const sensitiveTypes = new Set(['enter', 'leave', 'map', 'unmap']);
  for (const { event } of globalOrder) {
    if (sensitiveTypes.has(event.type)) {
      requireEvidence(event.seq >= input.delegation.fromSeq &&
        (input.delegation.toSeq === null || event.seq <= input.delegation.toSeq),
      'scope-violation', '档案包含委托区间之外的程序地址或映像记录');
    }
  }

  const replay = new ScopedReplay(catalogImages, input.context.processes).run(globalOrder);
  const disclosedSeqs = globalOrder.map(item => item.event.seq).sort((a, b) => a - b);
  requireEvidence(
    input.coverage.disclosed.firstSeq === (disclosedSeqs[0] ?? null) &&
    input.coverage.disclosed.lastSeq === (disclosedSeqs.at(-1) ?? null) &&
    input.coverage.packetCount === packets.length,
  'invalid-disclosure', '披露档案声明的覆盖范围与实际记录不一致');
  const windowCoversEnd = input.coverage.trace.terminalSeq !== null &&
    input.delegation.toSeq !== null && input.delegation.toSeq >= input.coverage.trace.terminalSeq &&
    input.delegation.fromSeq === 1;
  requireEvidence(input.coverage.partialRun === !windowCoversEnd, 'invalid-disclosure',
    '部分运行标志与委托区间不一致');
  if (windowCoversEnd) {
    requireEvidence(replay.complete, 'invalid-disclosure', '完整区间档案缺少运行终止记录');
  }

  const tally = tallySamples(rule, replay.samples);
  const integrity = [];
  if (replay.losses.length) {
    integrity.push('trace-loss');
  }
  if (replay.issues.length) {
    integrity.push('unresolved-trace-evidence');
  }
  const withinWindowVerdict =
    integrity.length === 0 && tally.meetsPolicy ? 'within-window-eligible' : 'within-window-blocked';

  return {
    verified: true,
    seal: expectedSeal,
    sourceSeal: input.source.seal,
    case: input.case,
    trace: input.trace,
    operation: input.delegation.operation,
    delegation: input.delegation,
    coverage: {
      ...input.coverage,
      runCoverage: windowCoversEnd ? 'full-run-window' : 'partial-run-window'
    },
    conclusion: {
      verdict: withinWindowVerdict,
      integrity,
      tally,
      samples: replay.samples,
      issues: replay.issues
    },
    packets: packets.map(packet => ({
      first: packet.first, last: packet.last, checksum: packet.checksum,
      merkleRoot: packet.merkleRoot, records: packet.records.length
    }))
  };
}
