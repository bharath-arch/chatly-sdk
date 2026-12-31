import { MediaError } from "./media.js";

/** Where a recording goes, piece by piece. A `FileSystemWritableFileStream` is one. */
export interface RecordingTarget {
  /** The next piece. The one after it comes when this is done */
  write(piece: Blob): unknown;
  /** There is no more. Also called if the recording failed */
  close?(): unknown;
}

const FOLDER = "chatly-recordings";

/**
 * A file in the private storage that the browser keeps for the page, so that a long recording
 * does not fill the memory. **Not encrypted**: whoever can use the browser profile can read it,
 * so remove it once it is saved elsewhere.
 */
export class RecordingFile implements RecordingTarget {
  private constructor(
    private readonly folder: FileSystemDirectoryHandle,
    private readonly handle: FileSystemFileHandle,
    private readonly stream: FileSystemWritableFileStream
  ) {}

  static async create(): Promise<RecordingFile> {
    if (typeof navigator.storage?.getDirectory !== "function") {
      throw new MediaError("This browser cannot store recordings", "not-supported");
    }
    const folder = await (await navigator.storage.getDirectory()).getDirectoryHandle(FOLDER, { create: true });
    const handle = await folder.getFileHandle(crypto.randomUUID(), { create: true });
    if (typeof handle.createWritable !== "function") {
      throw new MediaError("This browser cannot store recordings", "not-supported");
    }
    return new RecordingFile(folder, handle, await handle.createWritable());
  }

  /** Remove what was left over, for example because the page was closed. Not while one runs. */
  static async removeAll(): Promise<void> {
    const root = await navigator.storage.getDirectory();
    await root.removeEntry(FOLDER, { recursive: true }).catch((error: unknown) => {
      if ((error as Error).name !== "NotFoundError") throw error;
    });
  }

  write(piece: Blob): Promise<void> {
    return this.stream.write(piece);
  }

  close(): Promise<void> {
    return this.stream.close();
  }

  /** The recording, once it is over. It is not loaded into the memory. */
  async file(name: string, mimeType: string): Promise<File> {
    return new File([await this.handle.getFile()], name, { type: mimeType });
  }

  async remove(): Promise<void> {
    await this.folder.removeEntry(this.handle.name);
  }
}
