import type { DetectionRule } from './detection.types.js';

export const DETECTION_RULES: readonly DetectionRule[] = [
  {
    id: 'NPM-001',
    name: 'Potential curl network activity',
    description: 'Lifecycle script contains a curl command indicator.',
    category: 'network',
    severity: 'medium',
    pattern: /\bcurl\b/,
  },
  {
    id: 'NPM-002',
    name: 'Potential wget network activity',
    description: 'Lifecycle script contains a wget command indicator.',
    category: 'network',
    severity: 'medium',
    pattern: /\bwget\b/,
  },
];
