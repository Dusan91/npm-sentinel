import type { RiskLevel } from './risk.types.js';

export function classifyRiskScore(score: number): RiskLevel {
  if (!Number.isFinite(score) || !Number.isSafeInteger(score) || score < 0 || score > 100) {
    throw new Error('Risk score must be a finite integer from 0 through 100.');
  }

  if (score === 0) return 'NONE';
  if (score <= 19) return 'LOW';
  if (score <= 39) return 'MEDIUM';
  if (score <= 69) return 'HIGH';
  return 'CRITICAL';
}
