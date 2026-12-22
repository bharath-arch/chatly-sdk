import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID, scrypt } from "node:crypto";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { LocalIdentity } from "../models/user.js";
import { ConfigError, EncryptionError } from "../utils/errors.js";
import type { KeyStore } from "./adapters.js";
import { decodeIdentity, encodeIdentity, identityAad, secretAad } from "./identityCodec.js";

const FORMAT_VERSION = 1;
const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH = 32;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const SALT_LENGTH = 16;
// Fixed per format version rather than read from the file, so an edited file
// cannot weaken them. scrypt needs 128 * N * r bytes (128 MiB here).
const SCRYPT_PARAMS = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

interface EncryptedFile {
  version: number;
  salt: string;
  iv: string;
  ciphertext: string;
  tag: string;
}

function deriveKey(passphrase: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(passphrase, salt, KEY_LENGTH, SCRYPT_PARAMS, (error, key) =>
      error ? reject(error) : resolve(key)
    );
  });
}

/** File names are hashed so that an ID such as "../x" cannot escape the directory. */
function hash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function isNotFound(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

/**
 * Node.js key store: passphrase-encrypted files (scrypt + AES-256-GCM), one per
 * identity or secret, readable only by the current OS user.
 *
 * The passphrase cannot be recovered. If it is lost, so are the keys.
 */
export class EncryptedFileKeyStore implements KeyStore {
  private readonly directory: string;
  private readonly passphrase: string;
  // scrypt is slow on purpose, so derived keys are kept, and one salt is reused for
  // every file this instance writes. Each write still gets its own random IV.
  private readonly keys = new Map<string, Promise<Buffer>>();
  private readonly writeSalt = randomBytes(SALT_LENGTH).toString("base64");

  constructor(options: { directory: string; passphrase: string }) {
    if (!options.directory) {
      throw new ConfigError("EncryptedFileKeyStore needs a directory");
    }
    if (!options.passphrase) {
      throw new ConfigError("EncryptedFileKeyStore needs a non-empty passphrase");
    }
    this.directory = path.resolve(options.directory);
    this.passphrase = options.passphrase;
  }

  async save(identity: LocalIdentity): Promise<void> {
    const { userId } = identity;
    await this.write(this.identityPath(userId), identityAad(userId), encodeIdentity(identity));
  }

  async load(userId: string): Promise<LocalIdentity | undefined> {
    const plaintext = await this.read(this.identityPath(userId), identityAad(userId), userId);
    return plaintext && decodeIdentity(plaintext, userId);
  }

  async delete(userId: string): Promise<void> {
    const prefix = `${hash(userId)}.`; // Every file of this user starts with it
    let names: string[];
    try {
      names = await fs.readdir(this.directory);
    } catch (error) {
      if (isNotFound(error)) return;
      throw error;
    }
    await Promise.all(
      names
        .filter((name) => name.startsWith(prefix))
        .map((name) => fs.rm(path.join(this.directory, name), { force: true }))
    );
  }

  async saveSecret(userId: string, name: string, secret: Uint8Array): Promise<void> {
    await this.write(this.secretPath(userId, name), secretAad(userId, name), secret);
  }

  async loadSecret(userId: string, name: string): Promise<Uint8Array | undefined> {
    const plaintext = await this.read(this.secretPath(userId, name), secretAad(userId, name), userId);
    return plaintext && new Uint8Array(plaintext);
  }

  async deleteSecret(userId: string, name: string): Promise<void> {
    await fs.rm(this.secretPath(userId, name), { force: true });
  }

  private async write(target: string, aad: Uint8Array, plaintext: Uint8Array): Promise<void> {
    const key = await this.keyFor(this.writeSalt);
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);

    const file: EncryptedFile = {
      version: FORMAT_VERSION,
      salt: this.writeSalt,
      iv: iv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
    };

    await fs.mkdir(this.directory, { recursive: true, mode: 0o700 });
    // Write then rename, so a crash cannot leave a half-written key file.
    const temporary = `${target}.${randomUUID()}.tmp`;
    try {
      const handle = await fs.open(temporary, "wx", 0o600);
      try {
        await handle.writeFile(JSON.stringify(file));
        await handle.sync();
      } finally {
        await handle.close();
      }
      await fs.rename(temporary, target);
    } catch (error) {
      await fs.rm(temporary, { force: true });
      throw error;
    }
  }

  private async read(source: string, aad: Uint8Array, userId: string): Promise<Buffer | undefined> {
    let contents: string;
    try {
      contents = await fs.readFile(source, "utf8");
    } catch (error) {
      if (isNotFound(error)) return undefined;
      throw error;
    }

    try {
      const file = JSON.parse(contents) as EncryptedFile;
      if (file.version !== FORMAT_VERSION) {
        throw new EncryptionError("Unsupported key file version", { userId });
      }
      const key = await this.keyFor(file.salt);
      const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(file.iv, "base64"), {
        authTagLength: TAG_LENGTH,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(Buffer.from(file.tag, "base64"));
      return Buffer.concat([
        decipher.update(Buffer.from(file.ciphertext, "base64")),
        decipher.final(),
      ]);
    } catch (error) {
      if (error instanceof EncryptionError) throw error;
      throw new EncryptionError(
        "Could not decrypt the key file: wrong passphrase or damaged file",
        { userId }
      );
    }
  }

  private keyFor(salt: string): Promise<Buffer> {
    let key = this.keys.get(salt);
    if (!key) {
      key = deriveKey(this.passphrase, Buffer.from(salt, "base64"));
      this.keys.set(salt, key);
      key.catch(() => this.keys.delete(salt));
    }
    return key;
  }

  private identityPath(userId: string): string {
    return path.join(this.directory, `${hash(userId)}.json`);
  }

  private secretPath(userId: string, name: string): string {
    return path.join(this.directory, `${hash(userId)}.${hash(name)}.json`);
  }
}
