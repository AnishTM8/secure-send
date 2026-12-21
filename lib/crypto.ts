import {
  BASE64URL_REGEX,
  IV_BYTE_LENGTH,
  KDF_SALT_BYTE_LENGTH,
  KEY_BYTE_LENGTH,
  PBKDF2_ITERATIONS,
  WRAPPED_KEY_BYTE_LENGTH,
} from "./constants";

export interface EncryptedPayload {
  ciphertext: string;
  iv: string;
  key: string;
  hasPassphrase: boolean;
  kdfSalt?: string;
}

function getSubtleCrypto(): SubtleCrypto {
  if (typeof window === "undefined" || !window.crypto?.subtle) {
    throw new Error(
      "Web Crypto API is unavailable. Please use a modern browser over HTTPS or localhost.",
    );
  }
  return window.crypto.subtle;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
  if (!value || !BASE64URL_REGEX.test(value)) {
    throw new Error("Invalid base64url encoding.");
  }

  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLength = (4 - (normalized.length % 4)) % 4;
  if (paddingLength === 3) {
    throw new Error("Invalid base64url length.");
  }

  const binary = atob(normalized + "=".repeat(paddingLength));
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveWrappingKey(
  passphrase: string,
  saltBytes: Uint8Array<ArrayBuffer>,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const subtle = getSubtleCrypto();
  const passphraseBytes = new TextEncoder().encode(passphrase);

  const keyMaterial = await subtle.importKey(
    "raw",
    passphraseBytes,
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: KEY_BYTE_LENGTH * 8 },
    false,
    usages,
  );
}

/**
 * Generates a fresh 256-bit AES-GCM content key and 96-bit random IV in the browser
 * and encrypts the provided UTF-8 plaintext.
 *
 * When a non-empty passphrase is provided, generates a random 16-byte `kdfSalt`,
 * derives a 256-bit wrapping key via PBKDF2-HMAC-SHA256, and AES-GCM wraps the
 * content key as `wrapIv (12B) || wrappedKey (48B)` encoded into the `#fragment`.
 *
 * Neither plaintext, passphrase, nor raw/wrapped key ever leaves the client.
 */
export async function encryptSecret(
  plaintext: string,
  passphrase?: string,
): Promise<EncryptedPayload> {
  const subtle = getSubtleCrypto();

  const contentKey = await subtle.generateKey(
    { name: "AES-GCM", length: KEY_BYTE_LENGTH * 8 },
    true,
    ["encrypt", "decrypt"],
  );

  const iv = window.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(IV_BYTE_LENGTH)));
  const encodedPlaintext = new TextEncoder().encode(plaintext);

  const ciphertextBuffer = await subtle.encrypt(
    { name: "AES-GCM", iv },
    contentKey,
    encodedPlaintext,
  );

  const rawKeyBuffer = await subtle.exportKey("raw", contentKey);

  if (passphrase && passphrase.length > 0) {
    const saltBytes = window.crypto.getRandomValues(
      new Uint8Array(new ArrayBuffer(KDF_SALT_BYTE_LENGTH)),
    );
    const wrapIv = window.crypto.getRandomValues(
      new Uint8Array(new ArrayBuffer(IV_BYTE_LENGTH)),
    );
    const wrappingKey = await deriveWrappingKey(passphrase, saltBytes, ["encrypt"]);
    const wrappedBuffer = await subtle.encrypt(
      { name: "AES-GCM", iv: wrapIv },
      wrappingKey,
      rawKeyBuffer,
    );

    const combined = new Uint8Array(new ArrayBuffer(WRAPPED_KEY_BYTE_LENGTH));
    combined.set(wrapIv, 0);
    combined.set(new Uint8Array(wrappedBuffer), IV_BYTE_LENGTH);

    return {
      ciphertext: base64UrlEncode(new Uint8Array(ciphertextBuffer)),
      iv: base64UrlEncode(iv),
      key: base64UrlEncode(combined),
      hasPassphrase: true,
      kdfSalt: base64UrlEncode(saltBytes),
    };
  }

  return {
    ciphertext: base64UrlEncode(new Uint8Array(ciphertextBuffer)),
    iv: base64UrlEncode(iv),
    key: base64UrlEncode(new Uint8Array(rawKeyBuffer)),
    hasPassphrase: false,
  };
}

/**
 * Decrypts a base64url-encoded AES-256-GCM ciphertext using the IV from the
 * server and either a raw 256-bit key from `#fragment` or a passphrase-wrapped
 * key (`wrapIv || wrappedKey`) combined with `kdfSalt` and the user's passphrase.
 */
export async function decryptSecret(
  ciphertext: string,
  iv: string,
  keyFragmentBase64Url: string,
  options?: {
    passphrase?: string;
    kdfSalt?: string;
  },
): Promise<string> {
  const subtle = getSubtleCrypto();

  let rawKeyBytes: Uint8Array<ArrayBuffer>;

  if (options?.kdfSalt) {
    const passphrase = options.passphrase ?? "";
    if (!passphrase) {
      throw new Error("Passphrase is required to decrypt this secret.");
    }

    const saltBytes = base64UrlDecode(options.kdfSalt);
    if (saltBytes.byteLength !== KDF_SALT_BYTE_LENGTH) {
      throw new Error("Invalid key derivation salt length.");
    }

    const combined = base64UrlDecode(keyFragmentBase64Url);
    if (combined.byteLength !== WRAPPED_KEY_BYTE_LENGTH) {
      throw new Error("Invalid wrapped decryption key length.");
    }

    const wrapIv = combined.slice(0, IV_BYTE_LENGTH);
    const wrappedKeyBytes = combined.slice(IV_BYTE_LENGTH);
    const wrappingKey = await deriveWrappingKey(passphrase, saltBytes, ["decrypt"]);
    const unwrappedBuffer = await subtle.decrypt(
      { name: "AES-GCM", iv: wrapIv },
      wrappingKey,
      wrappedKeyBytes,
    );
    rawKeyBytes = new Uint8Array(unwrappedBuffer);
  } else {
    rawKeyBytes = base64UrlDecode(keyFragmentBase64Url);
  }

  if (rawKeyBytes.byteLength !== KEY_BYTE_LENGTH) {
    throw new Error("Invalid decryption key length.");
  }

  const ivBytes = base64UrlDecode(iv);
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error("Invalid initialization vector length.");
  }

  const ciphertextBytes = base64UrlDecode(ciphertext);

  const contentKey = await subtle.importKey(
    "raw",
    rawKeyBytes,
    { name: "AES-GCM", length: KEY_BYTE_LENGTH * 8 },
    false,
    ["decrypt"],
  );

  const plaintextBuffer = await subtle.decrypt(
    { name: "AES-GCM", iv: ivBytes },
    contentKey,
    ciphertextBytes,
  );

  return new TextDecoder().decode(plaintextBuffer);
}

/**
 * Extracts and trims the base64url decryption key from a URL fragment (`#...`).
 * Returns null if missing or malformed.
 */
export function extractKeyFromHash(hash: string): string | null {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!raw || !BASE64URL_REGEX.test(raw)) {
    return null;
  }
  return raw;
}
