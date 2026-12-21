import { Redis } from "@upstash/redis";

export interface StoredSecret {
  ciphertext: string;
  iv: string;
  burnAfterReading: boolean;
  hasPassphrase: boolean;
  kdfSalt?: string;
  expiresAt?: string;
}

interface MemoryEntry {
  record: StoredSecret;
  expiresAt: number;
}

const KEY_PREFIX = "secret:";
const MAX_MEMORY_ENTRIES = 10_000;

/**
 * Atomic Lua script for Upstash Redis:
 * - Returns nil if missing or expired.
 * - If burnAfterReading is explicitly false, returns the value while keeping the key & TTL intact.
 * - Otherwise deletes the key atomically before returning (preventing concurrent double-reads).
 */
const CONSUME_OR_READ_SCRIPT = `
local val = redis.call('GET', KEYS[1])
if not val then
  return nil
end
local ok, obj = pcall(cjson.decode, val)
if ok and type(obj) == 'table' and (obj.burnAfterReading == false or obj.hasPassphrase == true) then
  return val
end
redis.call('DEL', KEYS[1])
return val
`;

declare global {
  var __secureSendMemoryStore: Map<string, MemoryEntry> | undefined;
  var __secureSendRedisClient: Redis | null | undefined;
  var __secureSendWarnedFallback: boolean | undefined;
}

function getMemoryStore(): Map<string, MemoryEntry> {
  if (!globalThis.__secureSendMemoryStore) {
    globalThis.__secureSendMemoryStore = new Map<string, MemoryEntry>();
  }
  return globalThis.__secureSendMemoryStore;
}

function getRedisClient(): Redis | null {
  if (globalThis.__secureSendRedisClient !== undefined) {
    return globalThis.__secureSendRedisClient;
  }

  const url = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();

  if (url && token) {
    globalThis.__secureSendRedisClient = new Redis({ url, token });
  } else {
    globalThis.__secureSendRedisClient = null;
    if (!globalThis.__secureSendWarnedFallback) {
      globalThis.__secureSendWarnedFallback = true;
      console.warn(
        "[secure-send] UPSTASH_REDIS_REST_URL/UPSTASH_REDIS_REST_TOKEN not set; using in-memory fallback Map. Secrets will not persist across serverless cold starts.",
      );
    }
  }

  return globalThis.__secureSendRedisClient;
}

function pruneExpiredMemoryEntries(store: Map<string, MemoryEntry>, now: number): void {
  for (const [key, entry] of store.entries()) {
    if (entry.expiresAt <= now) {
      store.delete(key);
    }
  }
}

export function isUsingRedis(): boolean {
  return getRedisClient() !== null;
}

/**
 * Stores an encrypted secret with native TTL expiration.
 */
export async function saveSecret(
  id: string,
  record: StoredSecret,
  ttlSeconds: number,
): Promise<void> {
  const redis = getRedisClient();
  const storageKey = `${KEY_PREFIX}${id}`;

  if (redis) {
    await redis.set(storageKey, record, { ex: ttlSeconds });
    return;
  }

  const store = getMemoryStore();
  const now = Date.now();
  pruneExpiredMemoryEntries(store, now);

  if (store.size >= MAX_MEMORY_ENTRIES) {
    const oldestKey = store.keys().next().value;
    if (oldestKey !== undefined) {
      store.delete(oldestKey);
    }
  }

  store.set(storageKey, {
    record,
    expiresAt: now + ttlSeconds * 1000,
  });
}

/**
 * Atomically reads a secret and deletes it immediately when `burnAfterReading`
 * is true (default). When `burnAfterReading` is false, returns the secret
 * without deleting it so it stays readable until its TTL expires.
 * Returns null if the secret does not exist, has expired, or was already burned.
 */
export async function consumeSecret(id: string): Promise<StoredSecret | null> {
  const redis = getRedisClient();
  const storageKey = `${KEY_PREFIX}${id}`;

  if (redis) {
    const data = await redis.eval<never[], StoredSecret | string | null>(
      CONSUME_OR_READ_SCRIPT,
      [storageKey],
      [],
    );
    if (!data) {
      return null;
    }

    let parsed: Partial<StoredSecret> | null = null;
    if (typeof data === "string") {
      try {
        parsed = JSON.parse(data) as Partial<StoredSecret>;
      } catch {
        return null;
      }
    } else {
      parsed = data;
    }

    if (typeof parsed?.ciphertext !== "string" || typeof parsed?.iv !== "string") {
      return null;
    }

    const hasPassphrase = parsed.hasPassphrase === true;
    if (hasPassphrase && typeof parsed.kdfSalt !== "string") {
      return null;
    }

    return {
      ciphertext: parsed.ciphertext,
      iv: parsed.iv,
      burnAfterReading: parsed.burnAfterReading !== false,
      hasPassphrase,
      ...(hasPassphrase ? { kdfSalt: parsed.kdfSalt } : {}),
      ...(typeof parsed.expiresAt === "string" ? { expiresAt: parsed.expiresAt } : {}),
    };
  }

  const store = getMemoryStore();
  const entry = store.get(storageKey);
  if (!entry) {
    return null;
  }

  if (entry.expiresAt <= Date.now()) {
    store.delete(storageKey);
    return null;
  }

  // Delete synchronously before returning so concurrent requests cannot read twice.
  if (entry.record.burnAfterReading !== false) {
    store.delete(storageKey);
  }

  return entry.record;
}


/**
 * Deletes a secret from storage (used after successful decryption of a
 * passphrase-protected burn-after-reading secret).
 * Returns true if the secret existed and was deleted; false if missing or expired.
 */
export async function deleteSecret(id: string): Promise<boolean> {
  const redis = getRedisClient();
  const storageKey = `${KEY_PREFIX}${id}`;

  if (redis) {
    const deletedCount = await redis.del(storageKey);
    return deletedCount > 0;
  }

  const store = getMemoryStore();
  const entry = store.get(storageKey);
  if (!entry) {
    return false;
  }

  store.delete(storageKey);
  return entry.expiresAt > Date.now();
}