import { correlateRiskFindings, deduplicateExactRiskFindings } from './risk-correlation.js';
import { classifyRiskScore } from './risk-classifier.js';
import { normalizeRiskFindings } from './risk-normalizer.js';
import type {
  RiskAssessment,
  RiskAssessmentInput,
  RiskFinding,
  RiskRuleBreakdown,
} from './risk.types.js';
import {
  MAX_RISK_EXPLANATION_ITEMS,
  MAX_RISK_EXPLANATION_TEXT_LENGTH,
  RISK_WEIGHTS,
} from './risk.weights.js';

function compareRuleIds(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function buildRuleBreakdown(findings: readonly RiskFinding[]): RiskRuleBreakdown[] {
  const counts = new Map<RiskRuleBreakdown['ruleId'], number>();
  for (const finding of findings) {
    counts.set(finding.ruleId, (counts.get(finding.ruleId) ?? 0) + 1);
  }

  return [...counts.entries()]
    .sort(([left], [right]) => compareRuleIds(left, right))
    .map(([ruleId, findingCount]) => ({
      ruleId,
      findingCount,
      weightPerFinding: RISK_WEIGHTS[ruleId],
      rawWeightedScore: RISK_WEIGHTS[ruleId] * findingCount,
    }));
}

function validateAssessmentOutput(explanationTextLength: number, explanationCount: number): void {
  if (explanationCount > MAX_RISK_EXPLANATION_ITEMS) {
    throw new Error(`Risk explanation count exceeds the maximum of ${MAX_RISK_EXPLANATION_ITEMS}.`);
  }
  if (explanationTextLength > MAX_RISK_EXPLANATION_TEXT_LENGTH) {
    throw new Error(
      `Risk explanation text exceeds the maximum of ${MAX_RISK_EXPLANATION_TEXT_LENGTH} UTF-16 code units.`,
    );
  }
}

/**
 * Scores detector findings as deterministic review-priority heuristics.
 * A score is not a probability or verdict that a package is malicious.
 * The input trust boundary is ordinary non-Proxy data records and standard
 * dense arrays. Accessors and unsupported shapes are rejected without being
 * invoked. Arbitrary Proxies and hostile same-process executable objects are
 * unsupported because descriptor/prototype inspection may trigger Proxy traps.
 */
export function assessRisk(input: RiskAssessmentInput): RiskAssessment {
  const findings = normalizeRiskFindings(input);
  const deduplication = deduplicateExactRiskFindings(findings);
  const correlation = correlateRiskFindings(deduplication.findings);
  const rawWeightedScore = findings.reduce(
    (score, finding) => score + RISK_WEIGHTS[finding.ruleId],
    0,
  );
  const adjustedScore = Math.max(
    0,
    rawWeightedScore + deduplication.adjustment + correlation.adjustment,
  );
  const finalScore = Math.min(100, adjustedScore);
  if (!Number.isFinite(rawWeightedScore) || !Number.isFinite(adjustedScore) ||
    !Number.isFinite(finalScore) || rawWeightedScore < 0 || adjustedScore < 0 || finalScore < 0) {
    throw new Error('Risk assessment produced an invalid score.');
  }

  const explanations = [...deduplication.explanations, ...correlation.explanations];
  const ruleBreakdown = buildRuleBreakdown(findings);
  const explanationTextLength = explanations.reduce(
    (total, explanation) => total + explanation.explanation.length +
      explanation.ruleIds.reduce((idTotal, ruleId) => idTotal + ruleId.length, 0),
    0,
  ) + ruleBreakdown.reduce((total, entry) => total + entry.ruleId.length +
    String(entry.findingCount).length + String(entry.weightPerFinding).length +
    String(entry.rawWeightedScore).length, 0);
  validateAssessmentOutput(explanationTextLength, explanations.length + ruleBreakdown.length);

  return {
    originalFindingCount: findings.length,
    uniqueFindingCount: deduplication.findings.length,
    rawWeightedScore,
    deduplicationAdjustment: deduplication.adjustment,
    correlationAdjustment: correlation.adjustment,
    adjustedScore,
    finalScore,
    riskLevel: classifyRiskScore(finalScore),
    ruleBreakdown,
    explanations,
  };
}
