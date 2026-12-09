import { requireEvidence, sealObject } from '../checks.mjs';
import { buildDisclosure, parseDelegation } from './redact.mjs';

// 内部复核：以完整封存档案为基准重建预期披露，逐字段比对实际移交的档案。
// 审核方无法判断“是否漏抽了授权调用”，这一步只在发行团队内部完成。
export function reviewDisclosure({ source, catalogSnapshot, policySnapshot, packets, delegation, submitted }) {
  const scope = parseDelegation(delegation, policySnapshot.operations.map(rule => rule.name));
  const expected = buildDisclosure({
    source, catalogSnapshot, policySnapshot, packets, delegation: scope
  });

  requireEvidence(submitted && typeof submitted === 'object', 'invalid-disclosure',
    '待复核的披露档案必须是对象');
  requireEvidence(submitted.version === expected.manifest.version &&
    submitted.kind === expected.manifest.kind, 'invalid-disclosure',
    '披露档案版本或类型与内部基线不符');

  const findings = [];
  if (sealObject(submitted) !== expected.seal) {
    findings.push('seal-mismatch');
  }
  for (const key of Object.keys(expected.manifest)) {
    const expectedValue = JSON.stringify(expected.manifest[key]);
    const submittedValue = JSON.stringify(submitted[key] ?? null);
    if (expectedValue !== submittedValue) {
      findings.push(`field:${key}`);
    }
  }
  const extraKeys = Object.keys(submitted).filter(key => !(key in expected.manifest));
  if (extraKeys.length) {
    findings.push(`unexpected:${extraKeys.join(',')}`);
  }

  // 最小披露红线：移交档案不得出现任何未授权映像名称、符号名称或非委托操作。
  const fullImages = new Map(catalogSnapshot.images.map(image => [image.id, image]));
  for (const image of submitted.catalog?.images ?? []) {
    const full = fullImages.get(image.id);
    requireEvidence(full, 'invalid-disclosure', '披露档案包含完整目录中不存在的映像');
    if ('name' in image) {
      findings.push('leak:image-name');
    }
    for (const symbol of image.symbols ?? []) {
      if ('name' in symbol) {
        findings.push('leak:symbol-name');
      }
      if (symbol.operation !== scope.operation) {
        findings.push('leak:unauthorized-operation');
      }
    }
    const allowedImage = expected.manifest.catalog.images.some(item => item.id === image.id);
    if (!allowedImage) {
      findings.push('leak:unauthorized-image');
    }
  }

  // 前置上下文中的映射只能引用脱敏目录保留的授权映像。
  const allowedImageIds = new Set(expected.manifest.catalog.images.map(image => image.id));
  for (const process of submitted.context?.processes ?? []) {
    for (const mapping of process.mappings ?? []) {
      if (!allowedImageIds.has(mapping.image)) {
        findings.push('leak:context-unauthorized-image');
      }
    }
  }

  const inScopeCalls = source.report.replay.calls
    .filter(call => call.operation === scope.operation)
    .filter(call => call.start >= scope.fromSeq && call.end >= scope.fromSeq &&
      (scope.toSeq === null || (call.start <= scope.toSeq && call.end <= scope.toSeq)));
  const disclosedCount = expected.manifest.packets.reduce(
    (total, packet) => total + packet.records.filter(entry =>
      entry.event.type === 'enter').length, 0);
  requireEvidence(disclosedCount === inScopeCalls.length, 'invalid-disclosure',
    '内部基线的授权调用抽取数量异常');

  return {
    case: source.report.case,
    operation: scope.operation,
    expectedSeal: expected.seal,
    submittedSeal: sealObject(submitted),
    inScopeCalls: inScopeCalls.length,
    disclosedPackets: expected.manifest.packets.length,
    coverage: expected.manifest.coverage,
    findings,
    passed: findings.length === 0
  };
}
