import { MAX_COMPARISON_WORK } from './report-limits.js';
import { validateCanonicalReport } from './report-validation.js';
import type { CanonicalFinding, CanonicalReport, CanonicalThreat, ReportComparison, ReportComparisonEntry } from './report.types.js';
function signature(item: CanonicalFinding | CanonicalThreat): string { return JSON.stringify(item); }
export function compareReports(baselineInput: unknown, currentInput: unknown): ReportComparison {
  const baseline = validateCanonicalReport(baselineInput);
  const current = validateCanonicalReport(currentInput);
  const comparisonEntries = baseline.baseFindings.length + baseline.threats.length + current.baseFindings.length + current.threats.length;
  if (comparisonEntries > MAX_COMPARISON_WORK) throw new Error('Report comparison work limit exceeded.');
  const compatibleScope = baseline.tool.version === current.tool.version && baseline.analysisMode === current.analysisMode && baseline.scope.packageIdentity === current.scope.packageIdentity &&
    baseline.packageIdentities.claimed === current.packageIdentities.claimed && baseline.packageIdentities.observed === current.packageIdentities.observed &&
    JSON.stringify(baseline.packageIdentities.installedInstances) === JSON.stringify(current.packageIdentities.installedInstances) &&
    baseline.scope.completeness === current.scope.completeness && JSON.stringify(baseline.analyzedInputs) === JSON.stringify(current.analyzedInputs) &&
    baseline.scope.configurationIdentity === current.scope.configurationIdentity && baseline.scope.ruleSetIdentity === current.scope.ruleSetIdentity &&
    JSON.stringify(baseline.scope.availableAnalyzers) === JSON.stringify(current.scope.availableAnalyzers);
  const inputContentStatus = baseline.scope.contentIdentity === null || current.scope.contentIdentity === null ? 'unavailable'
    : baseline.scope.contentIdentity === current.scope.contentIdentity ? 'same' : 'changed';
  const inputContentChanged = inputContentStatus === 'changed';
  const before = new Map<string, CanonicalFinding | CanonicalThreat>(); const after = new Map<string, CanonicalFinding | CanonicalThreat>();
  for (const [kind, list] of [['base', baseline.baseFindings], ['threat', baseline.threats]] as const) for (const item of list) before.set(`${kind}:${item.fingerprint}`, item);
  for (const [kind, list] of [['base', current.baseFindings], ['threat', current.threats]] as const) for (const item of list) after.set(`${kind}:${item.fingerprint}`, item);
  if (before.size + after.size > MAX_COMPARISON_WORK) throw new Error('Report comparison work limit exceeded.');
  const entries: ReportComparisonEntry[] = [];
  for (const [key, item] of after) {
    const prior = before.get(key);
    entries.push({ fingerprint: item.fingerprint, kind: item.kind, status: prior === undefined ? 'new' : signature(prior) === signature(item) ? 'persistent' : 'changed', ruleId: item.ruleId, scopeQualified: compatibleScope });
  }
  for (const [key, item] of before) if (!after.has(key)) entries.push({ fingerprint: item.fingerprint, kind: item.kind, status: 'not-observed', ruleId: item.ruleId, scopeQualified: compatibleScope });
  entries.sort((a,b) => a.kind.localeCompare(b.kind) || a.fingerprint.localeCompare(b.fingerprint));
  return { schemaVersion: '1.2.0', compatibleScope, inputContentChanged, inputContentStatus, scopeExplanation: compatibleScope
      ? (inputContentStatus === 'changed' ? 'Analysis mode, tool, rules, analyzer availability, package identities, input identities, configuration identity, and completeness are compatible; input content changed.' : inputContentStatus === 'unavailable' ? 'Analysis scope is compatible, but input content identity is unavailable.' : 'Mode, tool, rules, analyzer availability, package identities, input identities, configuration identity, completeness, and input content are compatible.')
      : 'Analysis scope or configuration differs; absent findings are not described as resolved.', findings: entries,
    riskScoreChange: { available: false, explanation: compatibleScope && baseline.scope.completeness === 'complete' && current.scope.completeness === 'complete'
      ? 'Score arithmetic is internally consistent, but canonical reports omit raw analyzer inputs needed for independent risk recomputation; imported score claims are not compared.'
      : 'Risk scores are withheld because scope or completeness differs.' } };
}
