import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';

export const MAX_JAVASCRIPT_FILE_SIZE = 1024 * 1024;

export async function readJavaScriptFile(filePath: string): Promise<string> {
  let linkStats;

  try {
    linkStats = await lstat(filePath);
  } catch (error) {
    throw new Error(`Unable to inspect JavaScript file: ${filePath}`, {
      cause: error,
    });
  }

  if (linkStats.isSymbolicLink()) {
    throw new Error(`JavaScript file must not be a symbolic link: ${filePath}`);
  }

  if (!linkStats.isFile()) {
    throw new Error(`JavaScript path is not a regular file: ${filePath}`);
  }

  let fileHandle;

  try {
    if (
      typeof constants.O_RDONLY !== 'number' ||
      typeof constants.O_NOFOLLOW !== 'number' ||
      typeof constants.O_NONBLOCK !== 'number'
    ) {
      throw new Error('Required secure file-open flags are unavailable');
    }

    const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
    fileHandle = await open(filePath, flags);
  } catch (error) {
    throw new Error(`Unable to open JavaScript file: ${filePath}`, {
      cause: error,
    });
  }

  try {
    let fileStats;

    try {
      fileStats = await fileHandle.stat();
    } catch (error) {
      throw new Error(`Unable to inspect opened JavaScript file: ${filePath}`, {
        cause: error,
      });
    }

    if (!fileStats.isFile()) {
      throw new Error(`Opened JavaScript path is not a regular file: ${filePath}`);
    }

    if (fileStats.size > MAX_JAVASCRIPT_FILE_SIZE) {
      throw new Error(
        `JavaScript file exceeds the ${MAX_JAVASCRIPT_FILE_SIZE}-byte size limit: ${filePath}`,
      );
    }

    const buffer = Buffer.allocUnsafe(MAX_JAVASCRIPT_FILE_SIZE + 1);
    let bytesReadTotal = 0;

    while (bytesReadTotal < buffer.length) {
      let bytesRead: number;

      try {
        const result = await fileHandle.read(
          buffer,
          bytesReadTotal,
          buffer.length - bytesReadTotal,
          null,
        );
        bytesRead = result.bytesRead;
      } catch (error) {
        throw new Error(`Unable to read JavaScript file: ${filePath}`, {
          cause: error,
        });
      }

      if (bytesRead === 0) {
        break;
      }

      bytesReadTotal += bytesRead;

      if (bytesReadTotal > MAX_JAVASCRIPT_FILE_SIZE) {
        throw new Error(
          `JavaScript file exceeds the ${MAX_JAVASCRIPT_FILE_SIZE}-byte size limit: ${filePath}`,
        );
      }
    }

    return buffer.subarray(0, bytesReadTotal).toString('utf8');
  } finally {
    try {
      await fileHandle.close();
    } catch (error) {
      throw new Error(`Unable to close JavaScript file: ${filePath}`, {
        cause: error,
      });
    }
  }
}

// O_NOFOLLOW protects the final path component; symbolic links in parent
// directories are not prevented by this reader.
