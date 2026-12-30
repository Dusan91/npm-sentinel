import { createSentinel } from '../sdk/index.js';
import type { WorkerRequest, WorkerResponse, WorkerOperation } from './mcp.types.js';

const OPERATIONS: readonly WorkerOperation[] = ['scan_package','scan_javascript','scan_dependencies','hash_artifact','verify_integrity','scan_threats','generate_report','compare_reports'];
function safeCode(error: unknown): string {
  if (error !== null && typeof error === 'object' && 'code' in error && typeof (error as { code?: unknown }).code === 'string') return (error as { code: string }).code;
  return 'ANALYSIS_FAILED';
}

process.once('message', (raw: unknown) => {
  void (async () => {
    let response: WorkerResponse;
    try {
      if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('INVALID_INPUT');
      const request = raw as Partial<WorkerRequest>;
      if (typeof request.workspaceRoot !== 'string' || typeof request.operation !== 'string' || !OPERATIONS.includes(request.operation as WorkerOperation)) throw new Error('INVALID_INPUT');
      const sdk = createSentinel({ workspaceRoot: request.workspaceRoot });
      const input = request.input as Record<string, unknown>;
      let value: unknown;
      switch (request.operation) {
        case 'scan_package': value = await sdk.scanPackage(input as never); break;
        case 'scan_javascript': value = await sdk.scanJavaScript(input as never); break;
        case 'scan_dependencies': value = await sdk.scanDependencies(input as never); break;
        case 'hash_artifact': value = await sdk.hashArtifact(input as never); break;
        case 'verify_integrity': value = await sdk.verifyIntegrity(input as never); break;
        case 'scan_threats': value = await sdk.scanThreats(input as never); break;
        case 'generate_report': value = await sdk.generateReport(input as never); break;
        case 'compare_reports': value = await sdk.compareReports(input as never); break;
      }
      const serialized = JSON.stringify(value);
      if (Buffer.byteLength(serialized, 'utf8') > 16_777_216) throw new Error('RESPONSE_TOO_LARGE');
      response = { ok: true, value };
    } catch (error) { response = { ok: false, code: safeCode(error) }; }
    const send = process.send;
    if (process.connected && send) send.call(process, response, () => process.disconnect?.());
  })();
});
