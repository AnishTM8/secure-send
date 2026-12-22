export const TTL_OPTIONS = {
  "5m": { seconds: 5 * 60, label: "5 min" },
  "10m": { seconds: 10 * 60, label: "10 min" },
  "1h": { seconds: 60 * 60, label: "1 hour" },
  "6h": { seconds: 6 * 60 * 60, label: "6 hours" },
  "24h": { seconds: 24 * 60 * 60, label: "24 hours" },
  "7d": { seconds: 7 * 24 * 60 * 60, label: "7 days" },
} as const;

export type TtlOption = keyof typeof TTL_OPTIONS;
export type TtlUnit = "minutes" | "hours" | "days";

export const DEFAULT_TTL: TtlOption = "1h";

/** Bounds for custom TTLs (1 minute to 30 days). */
export const MIN_TTL_SECONDS = 60;
export const MAX_TTL_SECONDS = 30 * 24 * 60 * 60;

export function formatDuration(totalSeconds: number): string {
  if (totalSeconds % 86400 === 0) {
    const days = totalSeconds / 86400;
    return days === 1 ? "1 day" : `${days} days`;
  }
  if (totalSeconds % 3600 === 0) {
    const hours = totalSeconds / 3600;
    return hours === 1 ? "1 hour" : `${hours} hours`;
  }
  if (totalSeconds % 60 === 0) {
    const mins = totalSeconds / 60;
    return mins === 1 ? "1 min" : `${mins} min`;
  }
  return `${totalSeconds} sec`;
}

/** Maximum allowed plaintext size in UTF-8 bytes (64 KiB). */
export const MAX_PLAINTEXT_BYTES = 64 * 1024;

/**
 * Maximum allowed base64url ciphertext length.
 * AES-GCM adds a 16-byte authentication tag, and base64url expands 3 bytes to 4 chars.
 */
export const MAX_CIPHERTEXT_LENGTH = Math.ceil(((MAX_PLAINTEXT_BYTES + 16) * 4) / 3) + 4;

/** AES-GCM 96-bit IV (12 bytes) encodes to exactly 16 unpadded base64url characters. */
export const IV_BYTE_LENGTH = 12;
export const IV_BASE64URL_LENGTH = 16;

/** AES-256 key (32 bytes) encodes to exactly 43 unpadded base64url characters. */
export const KEY_BYTE_LENGTH = 32;
export const KEY_BASE64URL_LENGTH = 43;

/**
 * Passphrase-wrapped AES-256 key layout:
 * 12-byte wrap IV + 32-byte raw key + 16-byte AES-GCM auth tag = 60 bytes (80 base64url chars).
 */
export const WRAPPED_KEY_BYTE_LENGTH = IV_BYTE_LENGTH + KEY_BYTE_LENGTH + 16;
export const WRAPPED_KEY_BASE64URL_LENGTH = 80;

/** Random PBKDF2 salt (16 bytes) encodes to exactly 22 unpadded base64url characters. */
export const KDF_SALT_BYTE_LENGTH = 16;
export const KDF_SALT_BASE64URL_LENGTH = 22;

/** OWASP-aligned PBKDF2-HMAC-SHA256 iteration count (strictly client-side). */
export const PBKDF2_ITERATIONS = 210_000;

/** 16 random bytes (128 bits of entropy) encode to 22 unpadded base64url characters. */
export const SECRET_ID_REGEX = /^[A-Za-z0-9_-]{22}$/;

/** Base64url alphabet (RFC 4648 §5, unpadded). */
export const BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;

/** Strict no-cache headers attached to every secret API response. */
export const NO_CACHE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0",
  Pragma: "no-cache",
  Expires: "0",
  "Surrogate-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow, noarchive",
};
