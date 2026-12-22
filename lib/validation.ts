import {
  BASE64URL_REGEX,
  IV_BASE64URL_LENGTH,
  KDF_SALT_BASE64URL_LENGTH,
  MAX_CIPHERTEXT_LENGTH,
  MAX_TTL_SECONDS,
  MIN_TTL_SECONDS,
  SECRET_ID_REGEX,
  TTL_OPTIONS,
  type TtlOption,
} from "./constants";

export interface CreateSecretInput {
  ciphertext: string;
  iv: string;
  ttlSeconds: number;
  burnAfterReading: boolean;
  hasPassphrase: boolean;
  kdfSalt?: string;
}

export function isValidSecretId(id: string): boolean {
  return SECRET_ID_REGEX.test(id);
}

export function validateCreateSecretPayload(
  body: unknown,
): { ok: true; data: CreateSecretInput } | { ok: false; error: string } {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Invalid request body." };
  }

  const record = body as Record<string, unknown>;
  const allowedKeys = new Set([
    "ciphertext",
    "iv",
    "ttl",
    "ttlSeconds",
    "burnAfterReading",
    "hasPassphrase",
    "kdfSalt",
  ]);
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      return {
        ok: false,
        error:
          "Unexpected field in payload. Only ciphertext, iv, ttl, ttlSeconds, burnAfterReading, hasPassphrase, and kdfSalt are allowed.",
      };
    }
  }

  const { ciphertext, iv, ttl, ttlSeconds, burnAfterReading, hasPassphrase, kdfSalt } = record;

  if (typeof ciphertext !== "string" || ciphertext.length === 0) {
    return { ok: false, error: "ciphertext must be a non-empty string." };
  }
  if (ciphertext.length > MAX_CIPHERTEXT_LENGTH) {
    return { ok: false, error: "Encrypted secret exceeds maximum allowed size (64 KB)." };
  }
  if (ciphertext.length % 4 === 1 || !BASE64URL_REGEX.test(ciphertext)) {
    return { ok: false, error: "ciphertext must be valid unpadded base64url." };
  }

  if (typeof iv !== "string" || iv.length !== IV_BASE64URL_LENGTH) {
    return { ok: false, error: "iv must be a 12-byte base64url string." };
  }
  if (!BASE64URL_REGEX.test(iv)) {
    return { ok: false, error: "iv must be valid unpadded base64url." };
  }

  // Resolve TTL from either custom ttlSeconds or preset ttl key
  let resolvedTtlSeconds: number;
  if (ttlSeconds !== undefined) {
    if (
      typeof ttlSeconds !== "number" ||
      !Number.isInteger(ttlSeconds) ||
      ttlSeconds < MIN_TTL_SECONDS ||
      ttlSeconds > MAX_TTL_SECONDS
    ) {
      return {
        ok: false,
        error: `ttlSeconds must be an integer between ${MIN_TTL_SECONDS} (1 min) and ${MAX_TTL_SECONDS} (30 days).`,
      };
    }
    resolvedTtlSeconds = ttlSeconds;
  } else if (typeof ttl === "string" && ttl in TTL_OPTIONS) {
    resolvedTtlSeconds = TTL_OPTIONS[ttl as TtlOption].seconds;
  } else {
    return {
      ok: false,
      error: `Provide a valid ttl (${Object.keys(TTL_OPTIONS).join(", ")}) or ttlSeconds between 1 min and 30 days.`,
    };
  }

  if (burnAfterReading !== undefined && typeof burnAfterReading !== "boolean") {
    return { ok: false, error: "burnAfterReading must be a boolean." };
  }

  if (hasPassphrase !== undefined && typeof hasPassphrase !== "boolean") {
    return { ok: false, error: "hasPassphrase must be a boolean." };
  }

  const passphraseEnabled = hasPassphrase ?? false;
  if (passphraseEnabled) {
    if (
      typeof kdfSalt !== "string" ||
      kdfSalt.length !== KDF_SALT_BASE64URL_LENGTH ||
      !BASE64URL_REGEX.test(kdfSalt)
    ) {
      return {
        ok: false,
        error: "kdfSalt must be a 16-byte unpadded base64url string when hasPassphrase is true.",
      };
    }
  } else if (kdfSalt !== undefined) {
    return {
      ok: false,
      error: "kdfSalt is only allowed when hasPassphrase is true.",
    };
  }

  return {
    ok: true,
    data: {
      ciphertext,
      iv,
      ttlSeconds: resolvedTtlSeconds,
      burnAfterReading: burnAfterReading ?? true,
      hasPassphrase: passphraseEnabled,
      ...(passphraseEnabled ? { kdfSalt: kdfSalt as string } : {}),
    },
  };
}