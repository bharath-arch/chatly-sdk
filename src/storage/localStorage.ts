import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { StorageError } from '../utils/errors.js';
import { StorageProvider, StorageUploadResult } from './adapters.js';

/**
 * Keeps files in a folder on disk. Keys name files inside it: a key from a received message
 * is chosen by its sender, so one that leads outside is refused with a `StorageError`.
 */
export class LocalStorageProvider implements StorageProvider {
  public readonly name = 'local';
  private storageDir: string;

  constructor(storageDir: string = './storage') {
    this.storageDir = path.resolve(storageDir);
    // Ensure storage directory exists
    fs.mkdir(this.storageDir, { recursive: true }).catch(() => {});
  }

  async upload(
    data: string | Uint8Array,
    filename: string,
    _mimeType: string
  ): Promise<StorageUploadResult> {
    const filePath = this.pathOf(filename);
    const buffer = typeof data === 'string' ? Buffer.from(data, 'base64') : data;

    // Ensure parent directories exist
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    await fs.writeFile(filePath, buffer);

    return {
      storageKey: filename,
      url: `file://${filePath}`,
    };
  }

  async download(storageKey: string): Promise<string> {
    const filePath = this.pathOf(storageKey);
    const buffer = await fs.readFile(filePath);
    return buffer.toString('base64');
  }

  async delete(storageKey: string): Promise<void> {
    const filePath = this.pathOf(storageKey);
    try {
      await fs.unlink(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw error;
      }
    }
  }

  private pathOf(key: string): string {
    const filePath = typeof key === 'string' && !key.includes('\0') ? path.join(this.storageDir, key) : '';
    const inside = path.relative(this.storageDir, filePath);
    if (!filePath || !inside || inside === '..' || inside.startsWith(`..${path.sep}`) || path.isAbsolute(inside)) {
      throw new StorageError('The key is empty, or names a file outside the storage folder', false);
    }
    return filePath;
  }
}
