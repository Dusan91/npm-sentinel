import type { RiskRuleId } from './risk.types.js';

/** Review-priority heuristics, not probabilities of malware. */
export const RISK_WEIGHTS: Readonly<Record<RiskRuleId, number>> = Object.freeze({
  'NPM-001': 15,
  'NPM-002': 15,
  'JS-001': 25,
  'JS-002': 25,
  'OBF-001': 5,
  'OBF-002': 5,
  'OBF-003': 5,
  'OBF-004': 15,
  'OBF-005': 5,
  'OBF-006': 5,
  'OBF-007': 15,
  'OBF-008': 40,
  'DEP-001': 5,
  'DEP-002': 5,
  'DEP-003': 10,
  'DEP-004': 15,
  'DEP-005': 5,
  'DEP-006': 20,
  'DEP-007': 5,
  'DEP-008': 20,
  'INT-001': 70,
  'INT-002': 15,
  'INT-003': 15,
  'INT-004': 5,
  'INT-005': 30,
  'INT-006': 15,
});

// Covers the current upper bound of 200,000 JavaScript, 10,000 obfuscation,
// and six lifecycle findings, with room for safe integration headroom.
export const MAX_RISK_FINDINGS = 250_000;
// Eight Mi UTF-16 units accommodates ordinary overlapping source matches while
// keeping cumulative report processing bounded independently of source size.
export const MAX_RISK_INPUT_TEXT_LENGTH = 8_388_608;
// Four linear operations per eligible finding cover the 250,000-finding cap.
export const MAX_RISK_CORRELATION_WORK = 1_000_000;
// At most twelve duplicate summaries and two correlation summaries are emitted.
export const MAX_RISK_EXPLANATION_ITEMS = 64;
export const MAX_RISK_EXPLANATION_TEXT_LENGTH = 16_384;
