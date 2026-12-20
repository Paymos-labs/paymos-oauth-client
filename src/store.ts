import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  open,
  rename,
  unlink,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { OAuthClientError } from "./errors.js";
import { isPlainObject, parseSafeJson } from "./http.js";
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";

/** Maximum token store file size read into memory (1 MiB). */
export const DEFAULT_MAX_STORE_BYTES = 1_048_576;

export interface StoredTokenSet {
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly refreshToken?: string | undefined;
  readonly expiresAt?: number | undefined;
  readonly scope?: string | undefined;
  readonly idToken?: string | undefined;
  readonly issuer?: string | undefined;
  readonly resource?: string | undefined;
  readonly clientId?: string | undefined;
}

export interface TokenStore {
  get(key: string): Promise<StoredTokenSet | undefined>;
  set(key: string, tokenSet: StoredTokenSet): Promise<void>;
  delete(key: string): Promise<void>;
  listKeys(): Promise<readonly string[]>;
}

interface SerializedTokenStore {
  readonly version: 1;
  readonly entries: Record<string, StoredTokenSet>;
}

const FORBIDDEN_STORE_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

function validateStoreKey(key: string): string {
  if (
    typeof key !== "string" ||
    key.trim() === "" ||
    key.length > 512 ||
    FORBIDDEN_STORE_KEYS.has(key) ||
    containsControlChar(key) ||
    containsLoneSurrogate(key)
  ) {
    throw new OAuthClientError(
      "store_error",
      "Token store key must be a non-empty safe string without control characters.",
    );
  }
  return key;
}

function validateStoredTokenSet(raw: unknown): StoredTokenSet {
  if (!isPlainObject(raw)) {
    throw new OAuthClientError("store_error", "Stored token entry must be an object.");
  }
  const secrets: string[] = [];
  if (typeof raw.accessToken === "string") secrets.push(raw.accessToken);
  if (typeof raw.refreshToken === "string") secrets.push(raw.refreshToken);
  if (typeof raw.idToken === "string") secrets.push(raw.idToken);

  if (
    typeof raw.accessToken !== "string" ||
    raw.accessToken.length === 0 ||
    containsControlChar(raw.accessToken) ||
    containsLoneSurrogate(raw.accessToken) ||
    /\s/.test(raw.accessToken)
  ) {
    throw new OAuthClientError(
      "store_error",
      "Stored token entry is missing a valid accessToken.",
      { secrets },
    );
  }
  if (raw.tokenType !== "Bearer") {
    throw new OAuthClientError(
      "store_error",
      "Stored token entry has an unsupported tokenType.",
      { secrets },
    );
  }
  if (
    raw.refreshToken !== undefined &&
    (typeof raw.refreshToken !== "string" ||
      raw.refreshToken.length === 0 ||
      containsControlChar(raw.refreshToken) ||
      containsLoneSurrogate(raw.refreshToken) ||
      /\s/.test(raw.refreshToken))
  ) {
    throw new OAuthClientError(
      "store_error",
      "Stored token entry has an invalid refreshToken.",
      { secrets },
    );
  }
  if (
    raw.idToken !== undefined &&
    (typeof raw.idToken !== "string" ||
      raw.idToken.length === 0 ||
      containsControlChar(raw.idToken) ||
      containsLoneSurrogate(raw.idToken) ||
      /\s/.test(raw.idToken))
  ) {
    throw new OAuthClientError(
      "store_error",
      "Stored token entry has an invalid idToken.",
      { secrets },
    );
  }
  if (
    raw.expiresAt !== undefined &&
    (typeof raw.expiresAt !== "number" || !Number.isFinite(raw.expiresAt) || raw.expiresAt < 0)
  ) {
    throw new OAuthClientError(
      "store_error",
      "Stored token entry has an invalid expiresAt timestamp.",
      { secrets },
    );
  }
  const validateOptStr = (val: unknown, field: string): string | undefined => {
    if (val === undefined) return undefined;
    if (typeof val !== "string" || containsControlChar(val) || containsLoneSurrogate(val)) {
      throw new OAuthClientError(
        "store_error",
        `Stored token entry has an invalid "${field}" field.`,
        { secrets },
      );
    }
    return val;
  };

  const scope = validateOptStr(raw.scope, "scope");
  const issuer = validateOptStr(raw.issuer, "issuer");
  const resource = validateOptStr(raw.resource, "resource");
  const clientId = validateOptStr(raw.clientId, "clientId");

  return Object.freeze({
    accessToken: raw.accessToken,
    tokenType: "Bearer" as const,
    ...(raw.refreshToken !== undefined ? { refreshToken: raw.refreshToken } : {}),
    ...(raw.expiresAt !== undefined ? { expiresAt: raw.expiresAt } : {}),
    ...(scope !== undefined ? { scope } : {}),
    ...(raw.idToken !== undefined ? { idToken: raw.idToken } : {}),
    ...(issuer !== undefined ? { issuer } : {}),
    ...(resource !== undefined ? { resource } : {}),
    ...(clientId !== undefined ? { clientId } : {}),
  });
}

function parseSerializedStore(rawJson: string): SerializedTokenStore {
  let parsed: unknown;
  try {
    parsed = parseSafeJson(rawJson);
  } catch {
    throw new OAuthClientError("store_error", "Token store JSON is invalid.");
  }
  if (!isPlainObject(parsed) || parsed.version !== 1 || !isPlainObject(parsed.entries)) {
    throw new OAuthClientError(
      "store_error",
      "Token store file does not match the version 1 schema.",
    );
  }
  const entries: Record<string, StoredTokenSet> = Object.create(null) as Record<
    string,
    StoredTokenSet
  >;
  for (const [k, v] of Object.entries(parsed.entries)) {
    const key = validateStoreKey(k);
    entries[key] = validateStoredTokenSet(v);
  }
  return { version: 1, entries };
}

function isPosixPrivateOwnerAndMode(stat: { readonly mode: number; readonly uid: number }): boolean {
  if ((stat.mode & 0o077) !== 0) return false;
  if (typeof process.geteuid === "function" && stat.uid !== process.geteuid()) {
    return false;
  }
  return true;
}

async function assertNoSymlinkAncestors(existingDir: string): Promise<void> {
  let cursor = resolve(existingDir);
  while (true) {
    let st;
    try {
      st = await lstat(cursor);
    } catch (cause) {
      throw new OAuthClientError(
        "store_error",
        "Could not inspect token store ancestor directory.",
        { cause },
      );
    }
    if (st.isSymbolicLink()) {
      const isMacCompatRootLink =
        process.platform === "darwin" &&
        st.uid === 0 &&
        (cursor === "/var" || cursor === "/tmp" || cursor === "/etc");
      if (!isMacCompatRootLink) {
        throw new OAuthClientError(
          "store_error",
          "Token store ancestor path contains a symlink or non-directory component.",
        );
      }
    } else if (!st.isDirectory()) {
      throw new OAuthClientError(
        "store_error",
        "Token store ancestor path contains a symlink or non-directory component.",
      );
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
}

/**
 * Ephemeral in-memory `TokenStore` suitable for short-lived processes and tests.
 */
export class InMemoryTokenStore implements TokenStore {
  private readonly entries = new Map<string, StoredTokenSet>();

  async get(key: string): Promise<StoredTokenSet | undefined> {
    const validKey = validateStoreKey(key);
    return this.entries.get(validKey);
  }

  async set(key: string, tokenSet: StoredTokenSet): Promise<void> {
    const validKey = validateStoreKey(key);
    const valid = validateStoredTokenSet(tokenSet);
    this.entries.set(validKey, valid);
  }

  async delete(key: string): Promise<void> {
    const validKey = validateStoreKey(key);
    this.entries.delete(validKey);
  }

  async listKeys(): Promise<readonly string[]> {
    return Object.freeze([...this.entries.keys()]);
  }
}

export interface FileTokenStoreOptions {
  /** Maximum token store file size in bytes (default `1_048_576` = 1 MiB). */
  readonly maxBytes?: number | undefined;
  /**
   * On POSIX platforms, reject token files or parent directories with group/world
   * permissions (`mode & 0o077 !== 0`) or non-matching owner `uid`. Defaults to `true`.
   */
  readonly enforcePrivatePermissions?: boolean | undefined;
}

/**
 * Hardened private file-backed `TokenStore`:
 * - Walks ancestor segments via `lstat` to reject symlinked parent/ancestor directories
 *   before creating missing subdirectories one-by-one with `0700` permissions.
 * - Writes atomically via a unique `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`) temp file + `fsync` + `rename`.
 * - Rejects symlinks and hardlinks (`nlink > 1`) via `lstat` + `O_NOFOLLOW` + handle `fstat` identity check.
 * - Enforces POSIX `0700`/`0600` permissions and owner `uid` on both read and write,
 *   a strict 1 MiB read cap, JSON schema validation, and serialized read/write ordering.
 */
export class FileTokenStore implements TokenStore {
  readonly filePath: string;
  private readonly maxBytes: number;
  private readonly enforcePrivatePermissions: boolean;
  private opQueue: Promise<void> = Promise.resolve();

  constructor(filePath: string, options: FileTokenStoreOptions = {}) {
    if (
      typeof filePath !== "string" ||
      filePath.trim() === "" ||
      filePath.includes("\0") ||
      containsControlChar(filePath) ||
      containsLoneSurrogate(filePath)
    ) {
      throw new OAuthClientError(
        "store_error",
        "Token store file path must be a non-empty path without NUL or control characters.",
      );
    }
    const maxBytes = options.maxBytes ?? DEFAULT_MAX_STORE_BYTES;
    if (!Number.isInteger(maxBytes) || maxBytes <= 0 || maxBytes > DEFAULT_MAX_STORE_BYTES) {
      throw new OAuthClientError(
        "store_error",
        `maxBytes must be an integer between 1 and ${DEFAULT_MAX_STORE_BYTES}.`,
      );
    }
    this.filePath = resolve(filePath);
    this.maxBytes = maxBytes;
    this.enforcePrivatePermissions = options.enforcePrivatePermissions !== false;
  }

  private async ensurePrivateDir(): Promise<string> {
    const targetDir = dirname(this.filePath);
    const missing: string[] = [];
    let cursor = resolve(targetDir);

    while (true) {
      try {
        await lstat(cursor);
        break;
      } catch (cause) {
        if ((cause as NodeJS.ErrnoException).code !== "ENOENT") {
          throw new OAuthClientError(
            "store_error",
            "Could not inspect token store directory.",
            { cause },
          );
        }
        missing.push(cursor);
        const parent = dirname(cursor);
        if (parent === cursor) break;
        cursor = parent;
      }
    }

    // Reject any symlinked ancestor directory before creating missing segments.
    await assertNoSymlinkAncestors(cursor);

    for (let i = missing.length - 1; i >= 0; i -= 1) {
      const seg = missing[i]!;
      let created = false;
      try {
        await mkdir(seg, { mode: 0o700 });
        created = true;
      } catch (cause) {
        if ((cause as NodeJS.ErrnoException).code !== "EEXIST") {
          throw new OAuthClientError(
            "store_error",
            "Could not create private token store directory.",
            { cause },
          );
        }
      }
      if (created && process.platform !== "win32") {
        await chmod(seg, 0o700);
      }
      const segStat = await lstat(seg);
      if (segStat.isSymbolicLink() || !segStat.isDirectory()) {
        throw new OAuthClientError(
          "store_error",
          "Token store directory path is not an ordinary directory.",
        );
      }
    }

    const dirStat = await lstat(targetDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new OAuthClientError(
        "store_error",
        "Token store parent directory must be a regular directory (symlinks are rejected).",
      );
    }
    if (process.platform !== "win32" && this.enforcePrivatePermissions) {
      if (!isPosixPrivateOwnerAndMode(dirStat)) {
        throw new OAuthClientError(
          "store_error",
          "Token store parent directory has unsafe permissions or ownership (expected 0700 owned by current user).",
        );
      }
    }
    return targetDir;
  }

  private async readStoreUnlocked(): Promise<SerializedTokenStore> {
    let linkStat;
    try {
      linkStat = await lstat(this.filePath);
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException).code === "ENOENT") {
        return { version: 1, entries: Object.create(null) as Record<string, StoredTokenSet> };
      }
      throw new OAuthClientError("store_error", "Could not stat token store file.", { cause });
    }

    if (linkStat.isSymbolicLink() || !linkStat.isFile()) {
      throw new OAuthClientError(
        "store_error",
        "Token store path must be a regular file (symlinks are rejected).",
      );
    }
    if (linkStat.nlink > 1) {
      throw new OAuthClientError(
        "store_error",
        "Token store file must not have multiple hard links.",
      );
    }
    if (linkStat.size > this.maxBytes) {
      throw new OAuthClientError(
        "store_error",
        `Token store file exceeds maximum allowed size (${this.maxBytes} bytes).`,
      );
    }

    const dir = dirname(this.filePath);
    await assertNoSymlinkAncestors(dir);
    const dirStat = await lstat(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new OAuthClientError(
        "store_error",
        "Token store parent directory is not an ordinary directory.",
      );
    }

    if (process.platform !== "win32" && this.enforcePrivatePermissions) {
      if (!isPosixPrivateOwnerAndMode(dirStat)) {
        throw new OAuthClientError(
          "store_error",
          "Token store parent directory has unsafe permissions or ownership (expected 0700 owned by current user).",
        );
      }
      if (!isPosixPrivateOwnerAndMode(linkStat)) {
        throw new OAuthClientError(
          "store_error",
          "Token store file has unsafe permissions or ownership (expected 0600 owned by current user).",
        );
      }
    }

    const openFlags =
      fsConstants.O_RDONLY | (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0);
    let fh;
    try {
      fh = await open(this.filePath, openFlags);
      const openedStat = await fh.stat();
      if (
        !openedStat.isFile() ||
        openedStat.nlink > 1 ||
        openedStat.size > this.maxBytes ||
        (process.platform !== "win32" &&
          (openedStat.ino !== linkStat.ino || openedStat.dev !== linkStat.dev))
      ) {
        throw new OAuthClientError(
          "store_error",
          "Token store file changed unexpectedly during read.",
        );
      }
      if (
        process.platform !== "win32" &&
        this.enforcePrivatePermissions &&
        !isPosixPrivateOwnerAndMode(openedStat)
      ) {
        throw new OAuthClientError(
          "store_error",
          "Token store file permissions or ownership are unsafe.",
        );
      }
      const buf = Buffer.allocUnsafe(openedStat.size);
      let offset = 0;
      while (offset < openedStat.size) {
        const readRes = await fh.read(buf, offset, openedStat.size - offset, offset);
        if (readRes.bytesRead === 0) break;
        offset += readRes.bytesRead;
      }
      return parseSerializedStore(buf.subarray(0, offset).toString("utf8"));
    } catch (cause) {
      if (cause instanceof OAuthClientError) throw cause;
      throw new OAuthClientError("store_error", "Could not read token store file.", { cause });
    } finally {
      await fh?.close().catch(() => {});
    }
  }

  private async writeStoreUnlocked(store: SerializedTokenStore): Promise<void> {
    const dir = await this.ensurePrivateDir();

    // Refuse to overwrite a symlink, directory, or hardlinked file
    try {
      const existing = await lstat(this.filePath);
      if (existing.isSymbolicLink() || !existing.isFile()) {
        throw new OAuthClientError(
          "store_error",
          "Refusing to overwrite non-regular token store path (symlinks are rejected).",
        );
      }
      if (existing.nlink > 1) {
        throw new OAuthClientError(
          "store_error",
          "Refusing to overwrite hardlinked token store file.",
        );
      }
    } catch (cause) {
      if (cause instanceof OAuthClientError) throw cause;
      if ((cause as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new OAuthClientError("store_error", "Could not inspect token store target.", {
          cause,
        });
      }
    }

    const plainEntries: Record<string, StoredTokenSet> = {};
    for (const [k, v] of Object.entries(store.entries)) {
      plainEntries[k] = v;
    }
    const serialized = `${JSON.stringify({ version: 1, entries: plainEntries }, null, 2)}\n`;
    const serializedBytes = Buffer.byteLength(serialized, "utf8");
    if (serializedBytes > this.maxBytes) {
      throw new OAuthClientError(
        "store_error",
        `Serialized token store exceeds maximum allowed size (${this.maxBytes} bytes).`,
      );
    }

    const tempPath = join(dir, `.oauth-store-${randomBytes(12).toString("hex")}.tmp`);
    const createFlags =
      fsConstants.O_WRONLY |
      fsConstants.O_CREAT |
      fsConstants.O_EXCL |
      (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0);

    let fh;
    let tempCreated = false;
    try {
      fh = await open(tempPath, createFlags, 0o600);
      tempCreated = true;
      if (process.platform !== "win32") {
        await fh.chmod(0o600);
      }
      await fh.writeFile(serialized, "utf8");
      await fh.sync();
      await fh.close();
      fh = undefined;
      if (process.platform !== "win32") {
        await chmod(tempPath, 0o600);
      }
      await rename(tempPath, this.filePath);
      tempCreated = false;
    } catch (cause) {
      if (cause instanceof OAuthClientError) throw cause;
      throw new OAuthClientError("store_error", "Could not atomically write token store file.", {
        cause,
      });
    } finally {
      await fh?.close().catch(() => {});
      if (tempCreated) {
        await unlink(tempPath).catch(() => {});
      }
    }
  }

  private runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opQueue.then(fn, fn);
    this.opQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async get(key: string): Promise<StoredTokenSet | undefined> {
    const validKey = validateStoreKey(key);
    return this.runSerialized(async () => {
      const store = await this.readStoreUnlocked();
      return store.entries[validKey];
    });
  }

  async set(key: string, tokenSet: StoredTokenSet): Promise<void> {
    const validKey = validateStoreKey(key);
    const validToken = validateStoredTokenSet(tokenSet);
    await this.runSerialized(async () => {
      const store = await this.readStoreUnlocked();
      store.entries[validKey] = validToken;
      await this.writeStoreUnlocked(store);
    });
  }

  async delete(key: string): Promise<void> {
    const validKey = validateStoreKey(key);
    await this.runSerialized(async () => {
      const store = await this.readStoreUnlocked();
      if (Object.prototype.hasOwnProperty.call(store.entries, validKey)) {
        delete store.entries[validKey];
        await this.writeStoreUnlocked(store);
      }
    });
  }

  async listKeys(): Promise<readonly string[]> {
    return this.runSerialized(async () => {
      const store = await this.readStoreUnlocked();
      return Object.freeze(Object.keys(store.entries));
    });
  }
}
