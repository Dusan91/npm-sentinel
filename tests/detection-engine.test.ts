import { describe, expect, it } from 'vitest';
import type { LifecycleScript } from '../src/scanners/lifecycle-scanner.js';
import { detectSuspiciousCommands } from '../src/detection/detection-engine.js';
import { DETECTION_RULES } from '../src/detection/detection.rules.js';
import type {
  DetectionRule,
  SecurityFinding,
} from '../src/detection/detection.types.js';

describe('detectSuspiciousCommands', () => {
  it('detects a curl indicator and returns NPM-001', () => {
    const scripts: LifecycleScript[] = [
      { name: 'preinstall', command: 'curl https://example.com/setup.sh' },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([
      expect.objectContaining({
        ruleId: 'NPM-001',
        matchedText: 'curl',
        lifecycleScript: 'preinstall',
        command: 'curl https://example.com/setup.sh',
      }),
    ]);
  });

  it('detects a wget indicator and returns NPM-002', () => {
    const scripts: LifecycleScript[] = [
      { name: 'install', command: 'wget https://example.com/archive.tgz' },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([
      expect.objectContaining({
        ruleId: 'NPM-002',
        matchedText: 'wget',
        lifecycleScript: 'install',
        command: 'wget https://example.com/archive.tgz',
      }),
    ]);
  });

  it('detects both default rules in one lifecycle script', () => {
    const scripts: LifecycleScript[] = [
      {
        name: 'postinstall',
        command: 'curl https://example.com/a && wget https://example.com/b',
      },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([
      expect.objectContaining({ ruleId: 'NPM-001', matchedText: 'curl' }),
      expect.objectContaining({ ruleId: 'NPM-002', matchedText: 'wget' }),
    ]);
  });

  it('detects the same rule across three lifecycle scripts', () => {
    const scripts: LifecycleScript[] = [
      { name: 'preinstall', command: 'curl https://example.com/pre' },
      { name: 'install', command: 'curl https://example.com/install' },
      { name: 'postinstall', command: 'curl https://example.com/post' },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([
      expect.objectContaining({ ruleId: 'NPM-001', lifecycleScript: 'preinstall' }),
      expect.objectContaining({ ruleId: 'NPM-001', lifecycleScript: 'install' }),
      expect.objectContaining({ ruleId: 'NPM-001', lifecycleScript: 'postinstall' }),
    ]);
  });

  it('returns all eight SecurityFinding properties with exact values', () => {
    const scripts: LifecycleScript[] = [
      { name: 'install', command: 'curl https://example.com/file' },
    ];

    const findings = detectSuspiciousCommands(scripts);

    expect(findings).toEqual([
      {
        ruleId: 'NPM-001',
        name: 'Potential curl network activity',
        description: 'Lifecycle script contains a curl command indicator.',
        category: 'network',
        severity: 'medium',
        lifecycleScript: 'install',
        command: 'curl https://example.com/file',
        matchedText: 'curl',
      },
    ] satisfies SecurityFinding[]);
  });

  it('returns an empty array for empty scripts', () => {
    expect(detectSuspiciousCommands([])).toEqual([]);
  });

  it('returns no findings for an empty command', () => {
    const scripts: LifecycleScript[] = [{ name: 'preinstall', command: '' }];

    expect(detectSuspiciousCommands(scripts)).toEqual([]);
  });

  it('returns no findings for node setup.js', () => {
    const scripts: LifecycleScript[] = [
      { name: 'postinstall', command: 'node setup.js' },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([]);
  });

  it('does not match curl inside mycurl', () => {
    const scripts: LifecycleScript[] = [
      { name: 'install', command: 'mycurl https://example.com/file' },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([]);
  });

  it('does not match wget inside wgethelper', () => {
    const scripts: LifecycleScript[] = [
      { name: 'install', command: 'wgethelper https://example.com/file' },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([]);
  });

  it('returns only one finding for repeated curl occurrences in one script', () => {
    const scripts: LifecycleScript[] = [
      {
        name: 'postinstall',
        command: 'curl https://example.com/a && curl https://example.com/b',
      },
    ];

    expect(detectSuspiciousCommands(scripts)).toEqual([
      expect.objectContaining({
        ruleId: 'NPM-001',
        matchedText: 'curl',
        command: 'curl https://example.com/a && curl https://example.com/b',
      }),
    ]);
  });

  it('supports injected custom detection rules instead of default rules', () => {
    const scripts: LifecycleScript[] = [
      {
        name: 'install',
        command: 'fetch https://example.com/a && curl https://example.com/b',
      },
    ];
    const customRules: DetectionRule[] = [
      {
        id: 'CUSTOM-001',
        name: 'Potential fetch activity',
        description: 'Lifecycle script contains a fetch indicator.',
        category: 'network',
        severity: 'low',
        pattern: /\bfetch\b/,
      },
    ];

    expect(detectSuspiciousCommands(scripts, customRules)).toEqual([
      {
        ruleId: 'CUSTOM-001',
        name: 'Potential fetch activity',
        description: 'Lifecycle script contains a fetch indicator.',
        category: 'network',
        severity: 'low',
        lifecycleScript: 'install',
        command: 'fetch https://example.com/a && curl https://example.com/b',
        matchedText: 'fetch',
      },
    ]);
  });

  it('returns no findings when an empty rules array is provided', () => {
    const scripts: LifecycleScript[] = [
      { name: 'preinstall', command: 'curl https://example.com/file' },
    ];

    expect(detectSuspiciousCommands(scripts, [])).toEqual([]);
  });

  it('preserves input script order and detection rule order', () => {
    const scripts: LifecycleScript[] = [
      { name: 'postinstall', command: 'wget https://example.com/post && curl https://example.com/post' },
      { name: 'preinstall', command: 'curl https://example.com/pre && wget https://example.com/pre' },
    ];
    const rules: DetectionRule[] = [DETECTION_RULES[1]!, DETECTION_RULES[0]!];

    expect(detectSuspiciousCommands(scripts, rules)).toEqual([
      expect.objectContaining({ ruleId: 'NPM-002', lifecycleScript: 'postinstall' }),
      expect.objectContaining({ ruleId: 'NPM-001', lifecycleScript: 'postinstall' }),
      expect.objectContaining({ ruleId: 'NPM-002', lifecycleScript: 'preinstall' }),
      expect.objectContaining({ ruleId: 'NPM-001', lifecycleScript: 'preinstall' }),
    ]);
  });

  it('does not mutate input scripts, rules, or their properties', () => {
    const script: LifecycleScript = {
      name: 'install',
      command: 'curl https://example.com/file',
    };

    const rule: DetectionRule = {
      id: 'CUSTOM-002',
      name: 'Curl check',
      description: 'Checks for curl.',
      category: 'network',
      severity: 'medium',
      pattern: /\bcurl\b/,
    };

    const scripts = [script];
    const rules = [rule];

    const originalScripts = structuredClone(scripts);
    const originalRules = structuredClone(rules);
    const originalPatternLastIndex = rule.pattern.lastIndex;

    detectSuspiciousCommands(scripts, rules);

    expect(scripts).toEqual(originalScripts);
    expect(rules).toEqual(originalRules);
    expect(rule.pattern.lastIndex).toBe(originalPatternLastIndex);
  });

  it('returns deterministic results with a global regex and preserves its lastIndex', () => {
    const scripts: LifecycleScript[] = [
      { name: 'install', command: 'curl https://example.com/file' },
    ];
    const globalPattern = /curl/g;
    globalPattern.lastIndex = 2;
    const rules: DetectionRule[] = [
      {
        id: 'CUSTOM-GLOBAL',
        name: 'Global curl check',
        description: 'Checks curl with a global regex.',
        category: 'network',
        severity: 'medium',
        pattern: globalPattern,
      },
    ];

    const firstResult = detectSuspiciousCommands(scripts, rules);
    const secondResult = detectSuspiciousCommands(scripts, rules);

    expect(firstResult).toEqual(secondResult);
    expect(firstResult).toEqual([
      expect.objectContaining({ ruleId: 'CUSTOM-GLOBAL', matchedText: 'curl' }),
    ]);
    expect(globalPattern.lastIndex).toBe(2);
  });

  it('returns deterministic results with a sticky regex and preserves its lastIndex', () => {
    const scripts: LifecycleScript[] = [
      { name: 'install', command: 'curl https://example.com/file' },
    ];
    const stickyPattern = /curl/y;
    stickyPattern.lastIndex = 3;
    const rules: DetectionRule[] = [
      {
        id: 'CUSTOM-STICKY',
        name: 'Sticky curl check',
        description: 'Checks curl with a sticky regex.',
        category: 'network',
        severity: 'medium',
        pattern: stickyPattern,
      },
    ];

    const firstResult = detectSuspiciousCommands(scripts, rules);
    const secondResult = detectSuspiciousCommands(scripts, rules);

    expect(firstResult).toEqual(secondResult);
    expect(firstResult).toEqual([
      expect.objectContaining({ ruleId: 'CUSTOM-STICKY', matchedText: 'curl' }),
    ]);
    expect(stickyPattern.lastIndex).toBe(3);
  });
});
