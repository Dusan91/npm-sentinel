import type { RiskAdjustmentExplanation, RiskFinding, RiskRuleId } from './risk.types.js';
import { MAX_RISK_CORRELATION_WORK, RISK_WEIGHTS } from './risk.weights.js';

export interface DeduplicationResult {
  readonly findings: readonly RiskFinding[];
  readonly adjustment: number;
  readonly explanations: readonly RiskAdjustmentExplanation[];
}

export interface CorrelationResult {
  readonly adjustment: number;
  readonly explanations: readonly RiskAdjustmentExplanation[];
}

interface DuplicateSummary {
  groupCount: number;
  findingCount: number;
  scoreAdjustment: number;
}

interface LocationBucket {
  readonly base64Short: RiskFinding[];
  readonly base64Large: RiskFinding[];
  readonly obfuscatedExecution: RiskFinding[];
  readonly directExecution: RiskFinding[];
}

interface CorrelationSummary {
  groupCount: number;
  findingCount: number;
  scoreAdjustment: number;
  readonly ruleIds: Set<RiskRuleId>;
}

function compareStrings(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function hasSourceIdentity(finding: RiskFinding): finding is RiskFinding & { readonly filePath: string } {
  return typeof finding.filePath === 'string' && finding.filePath.trim().length > 0;
}

function findingIdentity(finding: RiskFinding & { readonly filePath: string }): string {
  return JSON.stringify([
    finding.ruleId,
    finding.name,
    finding.description,
    finding.severity,
    finding.category,
    finding.origin,
    finding.filePath ?? null,
    finding.nodeType ?? null,
    finding.location?.line ?? null,
    finding.location?.column ?? null,
    finding.lifecycleScript ?? null,
    finding.command ?? null,
    finding.matchedText ?? null,
    finding.evidence ?? null,
    finding.sourceIdentity ?? null,
    finding.dependencyName ?? null,
    finding.dependencySpecifier ?? null,
    finding.dependencyType ?? null,
    finding.installedPath ?? null,
    finding.resolved ?? null,
    finding.relatedReference ?? null,
    finding.dependencyScope ?? null,
    finding.artifactIdentity ?? null,
    finding.expectedMetadataIdentity ?? null,
    finding.integrityStatus ?? null,
    finding.integrityAlgorithm ?? null,
    finding.expectedDigest ?? null,
    finding.actualDigest ?? null,
    finding.conflictEvidence ?? null,
  ]);
}

export function deduplicateExactRiskFindings(
  findings: readonly RiskFinding[],
): DeduplicationResult {
  // Without a non-empty source identity, equal-looking records may belong to
  // different files. Keep those independent rather than inventing identity.
  const unique: RiskFinding[] = findings.filter((finding) => !hasSourceIdentity(finding));
  const sorted = findings
    .filter(hasSourceIdentity)
    .map((finding) => ({ finding, identity: findingIdentity(finding) }))
    .sort((left, right) => compareStrings(left.identity, right.identity));
  const duplicateSummaries = new Map<RiskRuleId, DuplicateSummary>();
  let adjustment = 0;
  let previousIdentity: string | undefined;
  let previousIdentityWasDuplicate = false;

  for (const item of sorted) {
    if (item.identity !== previousIdentity) {
      unique.push(item.finding);
      previousIdentity = item.identity;
      previousIdentityWasDuplicate = false;
      continue;
    }

    const weight = RISK_WEIGHTS[item.finding.ruleId];
    adjustment -= weight;
    const summary = duplicateSummaries.get(item.finding.ruleId);
    if (summary === undefined) {
      duplicateSummaries.set(item.finding.ruleId, {
        groupCount: 1,
        findingCount: 1,
        scoreAdjustment: -weight,
      });
    } else {
      if (!previousIdentityWasDuplicate) {
        summary.groupCount += 1;
      }
      summary.findingCount += 1;
      summary.scoreAdjustment -= weight;
    }
    previousIdentityWasDuplicate = true;
  }

  const explanations = [...duplicateSummaries.entries()]
    .sort(([left], [right]) => compareStrings(left, right))
    .map(([ruleId, summary]): RiskAdjustmentExplanation => ({
      kind: 'deduplication',
      ruleIds: [ruleId],
      groupCount: summary.groupCount,
      findingCount: summary.findingCount,
      scoreAdjustment: summary.scoreAdjustment,
      explanation: `Removed ${summary.findingCount} exact duplicate ${ruleId} finding(s) across ${summary.groupCount} identity group(s), adjusting score by ${summary.scoreAdjustment}.`,
    }));

  return { findings: unique, adjustment, explanations };
}

function createWorkCounter(): { consume(): void } {
  let work = 0;
  return {
    consume(): void {
      if (work >= MAX_RISK_CORRELATION_WORK) {
        throw new Error(`Risk correlation work exceeds the maximum of ${MAX_RISK_CORRELATION_WORK}.`);
      }
      work += 1;
    },
  };
}

function locationKey(finding: RiskFinding): string | undefined {
  if (!hasSourceIdentity(finding) || finding.location === undefined) {
    return undefined;
  }
  return JSON.stringify([finding.filePath, finding.location.line, finding.location.column]);
}

function addToBucket(bucket: LocationBucket, finding: RiskFinding): void {
  if (finding.ruleId === 'OBF-001') {
    bucket.base64Short.push(finding);
  } else if (finding.ruleId === 'OBF-004') {
    bucket.base64Large.push(finding);
  } else if (finding.ruleId === 'OBF-008') {
    bucket.obfuscatedExecution.push(finding);
  } else if (finding.ruleId === 'JS-001' || finding.ruleId === 'JS-002') {
    bucket.directExecution.push(finding);
  }
}

function correlatePairGroups(
  firstGroup: readonly RiskFinding[],
  secondGroup: readonly RiskFinding[],
  workCounter: { consume(): void },
): number | undefined {
  if (firstGroup.length === 0 || secondGroup.length === 0) {
    return undefined;
  }

  workCounter.consume();
  let totalWeight = 0;
  let maxWeight = 0;
  for (const group of [firstGroup, secondGroup]) {
    for (const finding of group) {
      workCounter.consume();
      const weight = RISK_WEIGHTS[finding.ruleId];
      totalWeight += weight;
      maxWeight = Math.max(maxWeight, weight);
    }
  }
  return maxWeight - totalWeight;
}

export function correlateRiskFindings(findings: readonly RiskFinding[]): CorrelationResult {
  const workCounter = createWorkCounter();
  const locations = new Map<string, LocationBucket>();

  for (const finding of findings) {
    workCounter.consume();
    const key = locationKey(finding);
    if (key === undefined || (
      finding.ruleId !== 'OBF-001' && finding.ruleId !== 'OBF-004' &&
      finding.ruleId !== 'OBF-008' && finding.ruleId !== 'JS-001' && finding.ruleId !== 'JS-002'
    )) {
      continue;
    }

    let bucket = locations.get(key);
    if (bucket === undefined) {
      bucket = {
        base64Short: [],
        base64Large: [],
        obfuscatedExecution: [],
        directExecution: [],
      };
      locations.set(key, bucket);
    }
    addToBucket(bucket, finding);
  }

  // OBF-005 is intentionally not placed in this map: the public finding
  // shape has no parent/range relationship that can prove it is OBF-008's
  // direct decoder argument. File or matched-text overlap alone is insufficient.
  const summaries = new Map<'base64-literal' | 'dynamic-execution', CorrelationSummary>();
  let adjustment = 0;
  for (const bucket of locations.values()) {
    workCounter.consume();
    const base64Adjustment = correlatePairGroups(
      bucket.base64Short,
      bucket.base64Large,
      workCounter,
    );
    if (base64Adjustment !== undefined) {
      adjustment += base64Adjustment;
      const summary = summaries.get('base64-literal') ?? {
        groupCount: 0,
        findingCount: 0,
        scoreAdjustment: 0,
        ruleIds: new Set<RiskRuleId>(),
      };
      summary.groupCount += 1;
      summary.findingCount += bucket.base64Short.length + bucket.base64Large.length;
      summary.scoreAdjustment += base64Adjustment;
      for (const finding of bucket.base64Short) {
        workCounter.consume();
        summary.ruleIds.add(finding.ruleId);
      }
      for (const finding of bucket.base64Large) {
        workCounter.consume();
        summary.ruleIds.add(finding.ruleId);
      }
      summaries.set('base64-literal', summary);
    }

    const executionAdjustment = correlatePairGroups(
      bucket.obfuscatedExecution,
      bucket.directExecution,
      workCounter,
    );
    if (executionAdjustment !== undefined) {
      adjustment += executionAdjustment;
      const summary = summaries.get('dynamic-execution') ?? {
        groupCount: 0,
        findingCount: 0,
        scoreAdjustment: 0,
        ruleIds: new Set<RiskRuleId>(),
      };
      summary.groupCount += 1;
      summary.findingCount += bucket.obfuscatedExecution.length + bucket.directExecution.length;
      summary.scoreAdjustment += executionAdjustment;
      for (const finding of bucket.obfuscatedExecution) {
        workCounter.consume();
        summary.ruleIds.add(finding.ruleId);
      }
      for (const finding of bucket.directExecution) {
        workCounter.consume();
        summary.ruleIds.add(finding.ruleId);
      }
      summaries.set('dynamic-execution', summary);
    }
  }

  const explanationText: Readonly<Record<'base64-literal' | 'dynamic-execution', string>> = {
    'base64-literal': 'Correlated OBF-001 and OBF-004 at identical file locations; the group uses the maximum applicable weight.',
    'dynamic-execution': 'Correlated OBF-008 with JS-001 or JS-002 at the same file location; the group uses the maximum applicable weight.',
  };
  const explanations = [...summaries.entries()]
    .sort(([left], [right]) => compareStrings(left, right))
    .map(([kind, summary]): RiskAdjustmentExplanation => ({
      kind: 'correlation',
      ruleIds: [...summary.ruleIds].sort(compareStrings),
      groupCount: summary.groupCount,
      findingCount: summary.findingCount,
      scoreAdjustment: summary.scoreAdjustment,
      explanation: `${explanationText[kind]} Adjusted by ${summary.scoreAdjustment} across ${summary.groupCount} group(s).`,
    }));

  return { adjustment, explanations };
}
