import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';

// A normal manifest fits comfortably; npm locks can be larger but remain bounded at 16 MiB.
export const MAX_DEPENDENCY_MANIFEST_BYTES = 1_048_576;
export const MAX_DEPENDENCY_LOCKFILE_BYTES = 16_777_216;

/**
 * Read one explicitly supplied regular file with a strict byte ceiling. O_NOFOLLOW
 * protects the final path component; parent-directory symlinks and path
 * containment are not checked. The lstat/open sequence still has a filesystem
 * race window, although the opened descriptor is revalidated and reads stay
 * bounded. Callers must supply the intended path; this reader never follows a
 * dependency specifier or discovers adjacent files.
 */
export async function readBoundedDependencyFile(
  filePath: string,
  maximumBytes: number,
  description: string,
): Promise<Buffer> {
  if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 0 || maximumBytes > MAX_DEPENDENCY_LOCKFILE_BYTES) {
    throw new Error(`Dependency file byte limit must be a safe integer from 0 through ${MAX_DEPENDENCY_LOCKFILE_BYTES}.`);
  }

  try {
    const pathStats = await lstat(filePath);
    if (pathStats.isSymbolicLink()) {
      throw new Error(`${description} must not be a symbolic link: ${filePath}`);
    }
    if (!pathStats.isFile()) {
      throw new Error(`${description} path is not a regular file: ${filePath}`);
    }
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(`${description} `)) {
      throw error;
    }
    throw new Error(`Unable to inspect ${description}: ${filePath}`, { cause: error });
  }

  if (typeof constants.O_NOFOLLOW !== 'number' || typeof constants.O_NONBLOCK !== 'number') {
    throw new Error('Required secure dependency file-open flags are unavailable.');
  }

  let fileHandle;
  try {
    fileHandle = await open(filePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    throw new Error(`Unable to open ${description}: ${filePath}`, { cause: error });
  }

  try {
    const openedStats = await fileHandle.stat();
    if (!openedStats.isFile()) {
      throw new Error(`Opened ${description} path is not a regular file: ${filePath}`);
    }
    if (openedStats.size > maximumBytes) {
      throw new Error(`${description} exceeds the ${maximumBytes}-byte size limit: ${filePath}`);
    }

    const buffer = Buffer.allocUnsafe(maximumBytes + 1);
    let totalBytes = 0;
    while (totalBytes < buffer.length) {
      const result = await fileHandle.read(buffer, totalBytes, buffer.length - totalBytes, null);
      if (result.bytesRead === 0) break;
      totalBytes += result.bytesRead;
    }
    if (totalBytes > maximumBytes) {
      throw new Error(`${description} exceeds the ${maximumBytes}-byte size limit: ${filePath}`);
    }
    return buffer.subarray(0, totalBytes);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(description)) throw error;
    throw new Error(`Unable to read ${description}: ${filePath}`, { cause: error });
  } finally {
    try {
      await fileHandle.close();
    } catch (error) {
      throw new Error(`Unable to close ${description}: ${filePath}`, { cause: error });
    }
  }
}
