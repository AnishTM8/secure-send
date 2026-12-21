import {
  BASE64URL_REGEX,
  IV_BASE64URL_LENGTH,
  KDF_SALT_BASE64URL_LENGTH,
  MAX_CIPHERTEXT_LENGTH,
  SECRET_ID_REGEX,
  TTL_OPTIONS,
  type TtlOption,
} from "./constants";

export interface CreateSecretInput {
  ciphertext: string;
  iv: string;
  ttl: TtlOption;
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
    "burnAfterReading",
    "hasPassphrase",
    "kdfSalt",
  ]);
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      return {
        ok: false,
        error:
          "Unexpected field in payload. Only ciphertext, iv, ttl, burnAfterReading, hasPassphrase, and kdfSalt are allowed.",
      };
    }
  }

  const { ciphertext, iv, ttl, burnAfterReading, hasPassphrase, kdfSalt } = record;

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

  if (typeof ttl !== "string" || !(ttl in TTL_OPTIONS)) {
    return { ok: false, error: "ttl must be one of: 10m, 1h, 24h." };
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
      ttl: ttl as TtlOption,
      burnAfterReading: burnAfterReading ?? true,
      hasPassphrase: passphraseEnabled,
      ...(passphraseEnabled ? { kdfSalt: kdfSalt as string } : {}),
    },
  };
}
