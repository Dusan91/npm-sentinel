import type { ThreatRuleId, ThreatSeverity } from './threat.types.js';

export interface ThreatRuleDefinition {
  readonly id: ThreatRuleId;
  readonly name: string;
  readonly severity: ThreatSeverity;
  readonly description: string;
}

export const THREAT_RULES: Readonly<Record<ThreatRuleId, ThreatRuleDefinition>> = {
  'SCT-001': { id: 'SCT-001', name: 'Potential dependency confusion', severity: 'high', description: 'An explicit expected registry policy differs from an observed source for the same package identity.' },
  'SCT-002': { id: 'SCT-002', name: 'Potential package impersonation', severity: 'high', description: 'A distinct observed dependency identity has existing package-name similarity evidence to a caller-supplied trusted reference.' },
  'SCT-003': { id: 'SCT-003', name: 'Install-time network activity indicator', severity: 'high', description: 'A lifecycle script contains an existing suspicious network-command indicator; network activity was not observed.' },
  'SCT-004': { id: 'SCT-004', name: 'Install-time dynamic execution indicator', severity: 'high', description: 'Dynamic execution evidence is associated with a lifecycle script through an explicit caller-declared file relationship.' },
  'SCT-005': { id: 'SCT-005', name: 'Obfuscated dynamic execution', severity: 'high', description: 'An existing combined obfuscation and dynamic-execution indicator was detected in one expression.' },
  'SCT-006': { id: 'SCT-006', name: 'Package integrity violation', severity: 'critical', description: 'The selected artifact did not match expected digest metadata.' },
  'SCT-007': { id: 'SCT-007', name: 'Suspicious dependency provenance', severity: 'high', description: 'Multiple dependency provenance indicators refer to the same dependency identity and scope.' },
  'SCT-008': { id: 'SCT-008', name: 'Multiple correlated threat categories', severity: 'high', description: 'At least three distinct base evidence categories are associated with one package instance.' },
};
