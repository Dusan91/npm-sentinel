import { createSentinel, SentinelError } from 'npm-sentinel';

/** The host application owns and authorizes this absolute workspace root. */
export async function inspectWorkspace(workspaceRoot: string): Promise<string> {
  const sentinel = createSentinel({ workspaceRoot, maxConcurrentOperations: 2 });
  try {
    const packageReport = await sentinel.scanPackage({ path: 'package.json' });
    const dependencyReport = await sentinel.scanDependencies({ path: 'package.json', lockfilePath: 'package-lock.json' });
    for (const report of [packageReport, dependencyReport]) {
      console.log(`${report.analysisMode}: score ${report.riskAssessment.finalScore}/100 (${report.riskAssessment.riskLevel})`);
      for (const finding of report.baseFindings) console.log(`${finding.ruleId}: ${finding.name}`);
    }
    return await sentinel.generateReport({ report: dependencyReport, format: 'json' });
  } catch (error) {
    if (error instanceof SentinelError) {
      console.error(`${error.code}: ${error.message}`);
      throw error;
    }
    throw new Error('NPM Sentinel integration failed.');
  }
}
