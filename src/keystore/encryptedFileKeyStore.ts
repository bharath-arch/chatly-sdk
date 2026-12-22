import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID, scrypt } from "node:crypto";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { LocalIdentity } from "../models/user.js";
import { ConfigError, EncryptionError } from "../utils/errors.js";
import type { KeyStore } from "./adapters.js";
import { decodeIdentity, encodeIdentity, identityAad } from "./identityCodec.js";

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

/**
 * Node.js key store: one passphrase-encrypted file per user (scrypt +
 * AES-256-GCM), readable only by the current OS user.
 *
 * The passphrase cannot be recovered. If it is lost, so are the keys.
 */
export class EncryptedFileKeyStore implements KeyStore {
  private readonly directory: string;
  private readonly passphrase: string;
  // scrypt is slow on purpose, and identities are loaded for every decrypt.
  private readonly keyCache = new Map<string, { salt: string; key: Promise<Buffer> }>();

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
    const salt = randomBytes(SALT_LENGTH);
    const key = await this.keyFor(userId, salt);
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
    cipher.setAAD(identityAad(userId));
    const ciphertext = Buffer.concat([cipher.update(encodeIdentity(identity)), cipher.final()]);

    const file: EncryptedFile = {
      version: FORMAT_VERSION,
      salt: salt.toString("base64"),
      iv: iv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
    };

    await fs.mkdir(this.directory, { recursive: true, mode: 0o700 });
    // Write then rename, so a crash cannot leave a half-written key file.
    const target = this.filePath(userId);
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

  async load(userId: string): Promise<LocalIdentity | undefined> {
    let contents: string;
    try {
      contents = await fs.readFile(this.filePath(userId), "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw error;
    }

    try {
      const file = JSON.parse(contents) as EncryptedFile;
      if (file.version !== FORMAT_VERSION) {
        throw new EncryptionError("Unsupported key file version", { userId });
      }
      const key = await this.keyFor(userId, Buffer.from(file.salt, "base64"));
      const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(file.iv, "base64"), {
        authTagLength: TAG_LENGTH,
      });
      decipher.setAAD(identityAad(userId));
      decipher.setAuthTag(Buffer.from(file.tag, "base64"));
      const plaintext = Buffer.concat([
        decipher.update(Buffer.from(file.ciphertext, "base64")),
        decipher.final(),
      ]);
      return decodeIdentity(plaintext, userId);
    } catch (error) {
      if (error instanceof EncryptionError) throw error;
      throw new EncryptionError(
        "Could not decrypt the stored identity: wrong passphrase or damaged key file",
        { userId }
      );
    }
  }

  async delete(userId: string): Promise<void> {
    this.keyCache.delete(userId);
    await fs.rm(this.filePath(userId), { force: true });
  }

  private keyFor(userId: string, salt: Buffer): Promise<Buffer> {
    const encodedSalt = salt.toString("base64");
    const cached = this.keyCache.get(userId);
    if (cached?.salt === encodedSalt) return cached.key;

    const key = deriveKey(this.passphrase, salt);
    this.keyCache.set(userId, { salt: encodedSalt, key });
    key.catch(() => this.keyCache.delete(userId));
    return key;
  }

  private filePath(userId: string): string {
    // Hashed so that an ID such as "../x" cannot escape the directory.
    const name = createHash("sha256").update(userId).digest("hex");
    return path.join(this.directory, `${name}.json`);
  }
}
