import { integer, requireEvidence, sealObject } from '../checks.mjs';
import { leafHash, merkleProof, merkleTree } from './merkle.mjs';

export const disclosureVersion = 1;
const maxDelegationSeq = 0xffffffff;

export function parseDelegation(input, operationNames) {
  requireEvidence(input && typeof input === 'object' && !Array.isArray(input),
    'invalid-input', '委托配置必须是对象');
  const allowed = new Set(operationNames);
  requireEvidence(allowed.has(input.operation), 'invalid-input',
    '委托操作不在封存案件的策略范围内');
  const fromSeq = input.fromSeq ?? 1;
  integer(fromSeq, '委托起始序号', 1, maxDelegationSeq);
  const toSeq = input.toSeq ?? null;
  if (toSeq !== null) {
    integer(toSeq, '委托结束序号', fromSeq, maxDelegationSeq);
  }
  return { operation: input.operation, fromSeq, toSeq };
}

function withinWindow(seq, window) {
  return seq >= window.fromSeq && (window.to === null || seq <= window.to);
}

function eventKey(event) {
  return event.seq;
}

export function buildDisclosure({ source, catalogSnapshot, policySnapshot, packets, delegation }) {
  requireEvidence(source.report.terminal, 'case-open', '只有封存完整的运行才能出具委托披露档案');
  const window = {
    operation: delegation.operation,
    fromSeq: delegation.fromSeq,
    to: delegation.toSeq ?? source.report.through
  };
  requireEvidence(window.fromSeq <= source.report.through, 'invalid-input',
    '委托起始序号超出运行证据范围');

  const decode = new Map(packets.map(packet => [packet.first, packet]));
  const orderedPackets = [...packets].sort((a, b) => a.first - b.first);
  const callRows = source.report.replay.calls;

  // 仅抽取委托操作的调用；跨区间边界的调用整体排除，避免把区间外证据算作证明。
  const inScope = callRows.filter(call => call.operation === window.operation &&
    withinWindow(call.start, window) && withinWindow(call.end, window));

  const selected = new Map();
  function include(packetFirst, seq) {
    const packet = decode.get(packetFirst);
    requireEvidence(packet, 'archive-mismatch', '封存报告引用的分片缺失');
    const event = packet.events.find(item => item.seq === seq);
    requireEvidence(event, 'archive-mismatch', '封存报告引用的记录在分片中缺失');
    selected.set(seq, { packetFirst, event });
  }

  const losses = source.report.replay.losses;
  const startSeqs = new Map();
  function rememberStart(event) {
    if (event.type === 'start') {
      startSeqs.set(`${event.pid}/${event.generation}`, event.seq);
    }
  }
  for (const packet of orderedPackets) {
    packet.events.forEach(rememberStart);
  }

  // 窗口开始时已在运行的进程没有可披露的 start（它在区间外），核验器需要显式上下文声明。
  // 其窗口前建立、窗口内仍有效的映射同样前置声明，否则窗口内调用无法解析地址。
  const contextProcesses = new Map();
  const inScopeProcesses = new Set(inScope.map(call => call.process));
  function noteContextProcess(pid, generation) {
    const key = `${pid}/${generation}`;
    if (!contextProcesses.has(key)) {
      contextProcesses.set(key, { pid, generation: Number(generation), mappings: [] });
    }
    return contextProcesses.get(key);
  }

  // 收集授权进程在窗口内的 map/unmap 生命周期，保证同基址复载的卸载链可重放。
  // 窗口之前的映射不进入披露记录，改由下方上下文重建处理。
  for (const packet of orderedPackets) {
    for (const event of packet.events) {
      if ((event.type === 'map' || event.type === 'unmap') && event.pid &&
        inScopeProcesses.has(`${event.pid}/${event.generation}`) &&
        withinWindow(event.seq, window)) {
        include(packet.first, event.seq);
      }
    }
  }

  for (const call of inScope) {
    // mapSeq 为 null 的调用没有有效映像归属（未知进程/未映射地址），无映射记录可抽取。
    // 窗口之前的映射由上下文声明承载，不进入披露记录以避免泄露区间外地址。
    if (call.mapSeq !== null && withinWindow(call.mapSeq, window)) {
      include(packetOf(orderedPackets, call.mapSeq), call.mapSeq);
    }
    include(packetOf(orderedPackets, call.start), call.start);
    include(packetOf(orderedPackets, call.end), call.end);
    const startSeq = startSeqs.get(call.process);
    requireEvidence(startSeq !== undefined, 'archive-mismatch',
      `调用进程 ${call.process} 缺少 start 记录`);
    if (withinWindow(startSeq, window)) {
      // start 只含进程号与代际，不含任何程序地址或映像信息。
      include(packetOf(orderedPackets, startSeq), startSeq);
    } else {
      const [pid, generation] = call.process.split('/').map(Number);
      noteContextProcess(pid, generation);
    }
    if (call.status !== 'completed') {
      const loss = losses.find(item => call.end >= item.first && call.end <= item.last);
      if (loss) {
        include(packetOf(orderedPackets, loss.first), loss.first);
      }
    }
  }

  // 重建各授权进程在窗口起点仍然存活的映射集合（按原始事件顺序回放 map/unmap/stop）。
  // 仅窗口前启动的进程需要上下文声明；窗口内启动的进程其 start/map 都在披露记录中。
  const liveRegions = new Map();
  const stopped = new Set();
  for (const key of inScopeProcesses) {
    liveRegions.set(key, []);
  }
  for (const packet of orderedPackets) {
    for (const event of packet.events) {
      if (!event.pid || event.seq >= window.fromSeq) {
        continue;
      }
      const key = `${event.pid}/${event.generation}`;
      if (!liveRegions.has(key)) {
        continue;
      }
      if (event.type === 'map') {
        liveRegions.get(key).push({
          seq: event.seq, base: event.base, size: event.size,
          offset: event.offset, image: event.image
        });
      } else if (event.type === 'unmap') {
        const regions = liveRegions.get(key);
        const index = regions.findIndex(region => region.base === event.base);
        if (index >= 0) {
          regions.splice(index, 1);
        }
      } else if (event.type === 'stop') {
        stopped.add(key);
      }
    }
  }
  for (const [key, process] of contextProcesses) {
    requireEvidence(!stopped.has(key), 'archive-mismatch',
      `前置进程 ${key} 在窗口起点前已停止`);
    process.mappings = liveRegions.get(key);
  }

  const terminalPacket = orderedPackets.find(packet => packet.terminal);
  let terminalSeq = null;
  if (terminalPacket) {
    const endEvent = terminalPacket.events.find(event => event.type === 'end');
    requireEvidence(endEvent, 'archive-mismatch', '终止分片缺少 end 记录');
    terminalSeq = endEvent.seq;
    if (window.to === null || terminalSeq <= window.to) {
      include(terminalPacket.first, terminalSeq);
    }
  }

  const imageIds = new Set();
  for (const process of contextProcesses.values()) {
    for (const mapping of process.mappings) {
      imageIds.add(mapping.image);
    }
  }
  const disclosedPackets = orderedPackets.map(packet => {
    const tree = merkleTree(packet.events.map(leafHash));
    const owned = [...selected.values()].filter(item => item.packetFirst === packet.first);
    for (const item of owned) {
      if (item.event.type === 'map') {
        imageIds.add(item.event.image);
      }
    }
    const records = owned
      .map(item => ({ index: packet.events.findIndex(event => event.seq === item.event.seq), event: item.event }))
      .sort((a, b) => eventKey(a.event) - eventKey(b.event))
      .map(({ index, event }) => ({
        index,
        event,
        proof: merkleProof(tree.layers, index)
      }));
    return {
      first: packet.first,
      last: packet.last,
      checksum: packet.checksum,
      recordCount: packet.events.length,
      merkleRoot: tree.root.toString('hex'),
      terminal: packet.terminal,
      records
    };
  }).filter(packet => packet.records.length > 0);

  // 脱敏目录：只保留承载授权调用的映像，以及其中承载委托操作的符号区间。
  requireEvidence(inScope.length > 0, 'empty-disclosure',
    '委托区间内没有该操作的任何调用，无法出具可核验档案');
  const redactedImages = catalogSnapshot.images
    .filter(image => imageIds.has(image.id))
    .map(image => ({
      id: image.id,
      size: image.size,
      symbols: image.symbols
        .filter(symbol => symbol.operation === window.operation)
        .map(symbol => ({ begin: symbol.begin, end: symbol.end, operation: symbol.operation, mode: symbol.mode }))
    }));
  requireEvidence(redactedImages.every(image => image.symbols.length > 0), 'invalid-disclosure',
    '授权调用的映像在目录中找不到委托操作符号');
  const redactedCatalog = { version: disclosureVersion, images: redactedImages };

  const rule = policySnapshot.operations.find(item => item.name === window.operation);
  requireEvidence(rule, 'invalid-input', '委托操作在策略中没有规则');
  const redactedPolicy = {
    version: disclosureVersion,
    name: policySnapshot.name,
    operation: {
      name: rule.name,
      acceptedModes: rule.acceptedModes,
      minimum: rule.minimum,
      maxFallback: rule.maxFallback,
      maxErrors: rule.maxErrors
    }
  };

  const disclosedSeqs = [...selected.keys()].sort((a, b) => a - b);
  const coverage = {
    requested: { fromSeq: window.fromSeq, toSeq: window.to },
    disclosed: { firstSeq: disclosedSeqs[0] ?? null, lastSeq: disclosedSeqs.at(-1) ?? null },
    trace: { terminalSeq, through: source.report.through },
    partialRun: !(window.fromSeq === 1 && terminalSeq !== null && window.to >= terminalSeq),
    packetCount: disclosedPackets.length
  };

  const manifest = {
    version: disclosureVersion,
    kind: 'boreal-scoped-disclosure',
    case: source.report.case,
    trace: source.report.trace,
    scope: { operation: window.operation },
    source: { seal: source.digest, catalog: source.report.catalog, policy: source.report.policy },
    delegation: { operation: window.operation, fromSeq: window.fromSeq, toSeq: window.to },
    context: {
      processes: [...contextProcesses.values()]
        .sort((a, b) => a.pid - b.pid || a.generation - b.generation)
    },
    catalog: redactedCatalog,
    policy: redactedPolicy,
    coverage,
    packets: disclosedPackets
  };
  return { manifest, seal: sealObject(manifest) };
}

function packetOf(orderedPackets, seq) {
  const packet = orderedPackets.find(item => item.first <= seq && seq <= item.last);
  requireEvidence(packet, 'archive-mismatch', `序号 ${seq} 找不到来源分片`);
  return packet.first;
}
