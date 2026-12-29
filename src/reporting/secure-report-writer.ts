import { constants } from 'node:fs';
import { lstat, open, unlink } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { MAX_IMPORTED_REPORT_BYTES, MAX_SERIALIZED_REPORT_BYTES } from './report-limits.js';
import type { ReportFormat } from './report.types.js';
import { renderHtmlReport } from './html-reporter.js';
import { renderJsonReport } from './json-reporter.js';
import { renderMarkdownReport } from './markdown-reporter.js';
import { renderSarifReport } from './sarif-reporter.js';

async function validateParentChain(destination: string): Promise<void> {
  const parent = dirname(destination);
  const parts: string[] = []; let cursor = parent;
  while (true) { parts.unshift(cursor); const next = dirname(cursor); if (next === cursor) break; cursor = next; }
  for (const part of parts) { const stat = await lstat(part); if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error('Report output parent must be a non-symlink directory.'); }
}
export async function writeReportFile(path: unknown, report: unknown, format: unknown, protectedInputs: unknown = []): Promise<void> {
  if (typeof path !== 'string' || path.length === 0 || path.length > 4_096) throw new Error('Report output path is invalid.');
  if (format !== 'json' && format !== 'html' && format !== 'markdown' && format !== 'sarif') throw new Error('Report format is unsupported.');
  if (!Array.isArray(protectedInputs) || Object.getPrototypeOf(protectedInputs) !== Array.prototype || protectedInputs.length > 35 ||
    Reflect.ownKeys(protectedInputs).length !== protectedInputs.length + 1 || Object.getOwnPropertySymbols(protectedInputs).length !== 0) throw new Error('Protected report inputs must be a bounded standard dense array.');
  const protectedPathValues: string[] = [];
  for (let index = 0; index < protectedInputs.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(protectedInputs, String(index));
    if (descriptor === undefined || !('value' in descriptor) || typeof descriptor.value !== 'string' || descriptor.value.length > 4_096) throw new Error('Protected report input identity is invalid.');
    protectedPathValues.push(descriptor.value);
  }
  const content = format === 'json' ? renderJsonReport(report) : format === 'html' ? renderHtmlReport(report) : format === 'markdown' ? renderMarkdownReport(report) : renderSarifReport(report);
  const destination = resolve(path);
  if (Buffer.byteLength(content, 'utf8') > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Report output exceeds its configured limit.');
  for (const input of protectedPathValues) if (resolve(input) === destination) throw new Error('Report output path matches an analyzed input.');
  await validateParentChain(destination);
  try { const prior = await lstat(destination); if (prior.isSymbolicLink() || !prior.isFile()) throw new Error('Report destination exists and is not an overwriteable regular file.'); throw new Error('Report destination already exists.'); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
  const handle = await open(destination, flags, 0o600);
  let created: { dev: number; ino: number } | undefined;
  try {
    const stat = await handle.stat(); if (!stat.isFile()) throw new Error('Opened report destination is not a regular file.');
    created = { dev: stat.dev, ino: stat.ino };
    const bytes = Buffer.from(content, 'utf8');
    let offset = 0;
    while (offset < bytes.length) { const { bytesWritten } = await handle.write(bytes, offset, Math.min(65_536, bytes.length - offset), offset); if (bytesWritten <= 0) throw new Error('Report output write made no progress.'); offset += bytesWritten; }
    await handle.sync();
    await handle.close();
  } catch (error) {
    await handle.close().catch(() => undefined);
    if (created !== undefined) {
      try { const now = await lstat(destination); if (now.isFile() && now.dev === created.dev && now.ino === created.ino) await unlink(destination); } catch { /* best-effort cleanup only */ }
    }
    throw error;
  }
}
export async function readReportFile(path: string): Promise<string> {
  if (typeof path !== 'string' || path.length === 0 || path.length > 4_096) throw new Error('Report input path is invalid.');
  const absolute = resolve(path);
  await validateParentChain(absolute);
  const handle = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try { const stat = await handle.stat(); if (!stat.isFile() || stat.size > MAX_IMPORTED_REPORT_BYTES) throw new Error('Imported report is nonregular or oversized.');
    const chunks: Buffer[] = []; let total = 0; const buffer = Buffer.alloc(65_536);
    while (true) { const { bytesRead } = await handle.read(buffer, 0, buffer.length, null); if (bytesRead === 0) break; total += bytesRead; if (total > MAX_IMPORTED_REPORT_BYTES) throw new Error('Imported report exceeds its configured limit.'); chunks.push(Buffer.from(buffer.subarray(0,bytesRead))); }
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, total));
  } finally { await handle.close(); }
}
