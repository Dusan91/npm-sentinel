import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';

export const MAX_INTEGRITY_ARTIFACT_BYTES = 67_108_864;
export const INTEGRITY_STREAM_CHUNK_BYTES = 65_536;

/**
 * Reads only the explicitly named artifact as raw bounded chunks. O_NOFOLLOW
 * protects the final path component. Parent symlinks and containment are not
 * checked; hard links are accepted. A concurrently modified regular file can
 * change during reading, so the digest describes the byte stream observed by
 * this pass rather than an atomic filesystem snapshot. No file is extracted
 * or executed.
 */
export async function readBoundedArtifact(
  filePath: string,
  onChunk: (chunk: Buffer) => void,
): Promise<number> {
  try {
    const stats = await lstat(filePath);
    if (stats.isSymbolicLink()) throw new Error(`Artifact must not be a symbolic link: ${filePath}`);
    if (!stats.isFile()) throw new Error(`Artifact path is not a regular file: ${filePath}`);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('Artifact ')) throw error;
    throw new Error(`Unable to inspect artifact: ${filePath}`, { cause: error });
  }
  if (typeof constants.O_NOFOLLOW !== 'number' || typeof constants.O_NONBLOCK !== 'number') {
    throw new Error('Required secure artifact-open flags are unavailable.');
  }

  let handle: FileHandle;
  try {
    handle = await open(filePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    throw new Error(`Unable to open artifact: ${filePath}`, { cause: error });
  }
  try {
    const openedStats = await handle.stat();
    if (!openedStats.isFile()) throw new Error(`Opened artifact is not a regular file: ${filePath}`);
    if (openedStats.size > MAX_INTEGRITY_ARTIFACT_BYTES) {
      throw new Error(`Artifact exceeds the ${MAX_INTEGRITY_ARTIFACT_BYTES}-byte size limit: ${filePath}`);
    }

    const chunk = Buffer.allocUnsafe(INTEGRITY_STREAM_CHUNK_BYTES);
    let total = 0;
    while (true) {
      const { bytesRead } = await handle.read(chunk, 0, chunk.length, null);
      if (bytesRead === 0) break;
      if (bytesRead > MAX_INTEGRITY_ARTIFACT_BYTES - total) {
        throw new Error(`Artifact exceeds the ${MAX_INTEGRITY_ARTIFACT_BYTES}-byte size limit: ${filePath}`);
      }
      onChunk(chunk.subarray(0, bytesRead));
      total += bytesRead;
    }
    return total;
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('Artifact ')) throw error;
    throw new Error(`Unable to read artifact: ${filePath}`, { cause: error });
  } finally {
    await handle.close();
  }
}
