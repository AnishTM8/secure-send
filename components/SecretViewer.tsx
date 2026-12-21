"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  KEY_BASE64URL_LENGTH,
  SECRET_ID_REGEX,
  WRAPPED_KEY_BASE64URL_LENGTH,
} from "@/lib/constants";
import { decryptSecret, extractKeyFromHash } from "@/lib/crypto";
import { CopyButton } from "./CopyButton";

type ViewerStatus =
  | "ready"
  | "loading"
  | "unlock_retry"
  | "revealed"
  | "not_found"
  | "missing_key"
  | "decrypt_error"
  | "error";

interface CachedEncryptedPayload {
  ciphertext: string;
  iv: string;
  burnAfterReading: boolean;
  hasPassphrase: boolean;
  kdfSalt?: string;
  expiresAt?: string;
  keyFragment: string;
}

interface SecretViewerProps {
  id: string;
}

function formatExpiryLabel(expiresAt?: string): string {
  if (!expiresAt) return "Available until expiry";
  const remainingMs = new Date(expiresAt).getTime() - Date.now();
  if (!Number.isFinite(remainingMs) || remainingMs <= 0) {
    return "Expires soon";
  }

  const totalMinutes = Math.ceil(remainingMs / 60_000);
  if (totalMinutes < 2) return "Expires in <2 min";
  if (totalMinutes < 60) return `Expires in ${totalMinutes} min`;

  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return minutes > 0 ? `Expires in ${hours}h ${minutes}m` : `Expires in ${hours}h`;
}

export function SecretViewer({ id }: SecretViewerProps) {
  const isValidId = SECRET_ID_REGEX.test(id);
  const [status, setStatus] = useState<ViewerStatus>(isValidId ? "ready" : "not_found");
  const [requiresPassphrase, setRequiresPassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [cachedPayload, setCachedPayload] = useState<CachedEncryptedPayload | null>(null);
  const cachedPayloadRef = useRef<CachedEncryptedPayload | null>(null);
  const revealInFlightRef = useRef(false);
  const passphraseInputRef = useRef<HTMLInputElement | null>(null);
  const [plaintext, setPlaintext] = useState("");
  const [wasBurned, setWasBurned] = useState(true);
  const [hasPassphrase, setHasPassphrase] = useState(false);
  const [expiresAt, setExpiresAt] = useState<string | undefined>(undefined);
  const [isMasked, setIsMasked] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Client-side only inspection of the URL fragment so we can detect whether
  // a link is standard (43 chars), passphrase-wrapped (80 chars), or truncated
  // WITHOUT making any API request on load (preserves bot-safe preview behavior).
  useEffect(() => {
    if (!isValidId) {
      return;
    }
    const historyState = window.history.state as { burned?: boolean } | null;
    if (historyState?.burned) {
      setStatus("not_found");
      return;
    }
    const key = extractKeyFromHash(window.location.hash);
    if (!key) {
      setStatus("missing_key");
      return;
    }
    if (key.length === WRAPPED_KEY_BASE64URL_LENGTH) {
      setRequiresPassphrase(true);
      setHasPassphrase(true);
      return;
    }
    if (key.length !== KEY_BASE64URL_LENGTH) {
      setStatus("missing_key");
    }
  }, [isValidId]);

  async function tryDecrypt(payload: CachedEncryptedPayload, inputPassphrase: string) {
    setErrorMessage(null);
    setStatus("loading");

    try {
      const decrypted = await decryptSecret(
        payload.ciphertext,
        payload.iv,
        payload.keyFragment,
        payload.hasPassphrase && payload.kdfSalt
          ? { passphrase: inputPassphrase, kdfSalt: payload.kdfSalt }
          : undefined,
      );

      // Clear sensitive temporary state and mark burned only AFTER decryption succeeds.
      cachedPayloadRef.current = null;
      setCachedPayload(null);
      setPassphrase("");
      setShowPassphrase(false);
      setPlaintext(decrypted);

      if (payload.burnAfterReading) {
        if (payload.hasPassphrase) {
          await fetch(`/api/secrets/${encodeURIComponent(id)}/burn`, {
            method: "POST",
            cache: "no-store",
          }).catch(() => {});
        }
        window.history.replaceState({ burned: true }, "", window.location.pathname);
      }

      setStatus("revealed");
    } catch {
      if (payload.hasPassphrase && payload.kdfSalt) {
        // Never clear the cached ciphertext on a DecryptionError / wrong passphrase.
        // Keep it in both ref and React state so the user can retry in this tab
        // without calling /reveal again or replacing history state with "burned".
        cachedPayloadRef.current = payload;
        setCachedPayload(payload);
        setRequiresPassphrase(true);
        setHasPassphrase(true);
        setErrorMessage("Incorrect passphrase. Please try again.");
        setStatus("unlock_retry");
        requestAnimationFrame(() => passphraseInputRef.current?.focus());
      } else {
        cachedPayloadRef.current = null;
        setCachedPayload(null);
        setStatus("decrypt_error");
      }
    }
  }

  async function handleReveal(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();

    if (revealInFlightRef.current) {
      return;
    }

    // Always retry from the synchronously cached in-memory payload without calling /reveal again.
    const existingPayload = cachedPayloadRef.current ?? cachedPayload;
    if (existingPayload) {
      if (existingPayload.hasPassphrase && passphrase.length === 0) {
        setRequiresPassphrase(true);
        setHasPassphrase(true);
        setErrorMessage("Please enter the passphrase to unlock this secret.");
        setStatus("unlock_retry");
        passphraseInputRef.current?.focus();
        return;
      }
      revealInFlightRef.current = true;
      try {
        await tryDecrypt(existingPayload, passphrase);
      } finally {
        revealInFlightRef.current = false;
      }
      return;
    }

    const key = extractKeyFromHash(window.location.hash);
    if (
      !key ||
      (key.length !== KEY_BASE64URL_LENGTH && key.length !== WRAPPED_KEY_BASE64URL_LENGTH)
    ) {
      setStatus("missing_key");
      return;
    }

    // Block empty passphrase submits client-side BEFORE calling POST /api/secrets/[id]/reveal
    // so an accidental click never burns a passphrase-protected secret.
    const expectsPassphrase =
      requiresPassphrase || key.length === WRAPPED_KEY_BASE64URL_LENGTH;
    if (expectsPassphrase && passphrase.length === 0) {
      setRequiresPassphrase(true);
      setHasPassphrase(true);
      setErrorMessage("Please enter the passphrase before revealing this secret.");
      requestAnimationFrame(() => passphraseInputRef.current?.focus());
      return;
    }

    revealInFlightRef.current = true;
    setStatus("loading");
    setErrorMessage(null);

    try {
      const response = await fetch(`/api/secrets/${encodeURIComponent(id)}/reveal`, {
        method: "POST",
        cache: "no-store",
      });

      if (response.status === 404) {
        setStatus("not_found");
        return;
      }

      const data = (await response.json().catch(() => null)) as
        | {
            ciphertext?: string;
            iv?: string;
            burnAfterReading?: boolean;
            hasPassphrase?: boolean;
            kdfSalt?: string;
            expiresAt?: string;
            error?: string;
          }
        | null;

      if (!response.ok || !data?.ciphertext || !data?.iv) {
        throw new Error(data?.error ?? "Unable to retrieve secret.");
      }

      const burned = data.burnAfterReading !== false;
      const passphraseProtected = data.hasPassphrase === true;
      setWasBurned(burned);
      setHasPassphrase(passphraseProtected);
      setExpiresAt(data.expiresAt);

      if (passphraseProtected && (!data.kdfSalt || key.length !== WRAPPED_KEY_BASE64URL_LENGTH)) {
        if (burned) {
          window.history.replaceState({ burned: true }, "", window.location.pathname);
        }
        setStatus("decrypt_error");
        return;
      }

      const payload: CachedEncryptedPayload = {
        ciphertext: data.ciphertext,
        iv: data.iv,
        burnAfterReading: burned,
        hasPassphrase: passphraseProtected,
        kdfSalt: data.kdfSalt,
        expiresAt: data.expiresAt,
        keyFragment: key,
      };

      // Persist fetched ciphertext in both ref and state BEFORE attempting decryption.
      cachedPayloadRef.current = payload;
      setCachedPayload(payload);

      // If the server indicates a passphrase is required and none was provided,
      // hold the encrypted payload in memory so the user can enter it cleanly.
      if (passphraseProtected && passphrase.length === 0) {
        setRequiresPassphrase(true);
        setErrorMessage("Please enter the passphrase to unlock this secret.");
        setStatus("unlock_retry");
        requestAnimationFrame(() => passphraseInputRef.current?.focus());
        return;
      }

      await tryDecrypt(payload, passphrase);
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : "Network error while revealing the secret.",
      );
      setStatus("error");
    } finally {
      revealInFlightRef.current = false;
    }
  }

  function renderStatusBadges(options: { showPassphrase: boolean }) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
            wasBurned
              ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:border-amber-500/30 dark:text-amber-300"
              : "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:border-emerald-500/30 dark:text-emerald-300"
          }`}
        >
          {wasBurned ? "Burned after reading" : formatExpiryLabel(expiresAt)}
        </span>

        {options.showPassphrase && (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-700 dark:border-sky-500/30 dark:text-sky-300">
            <svg
              width="12"
              height="12"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
            Passphrase required
          </span>
        )}
      </div>
    );
  }

  if (status === "not_found") {
    return (
      <section className="rounded-2xl border border-zinc-200 bg-white/90 p-6 text-center shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-10 dark:border-zinc-800/90 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-zinc-200 bg-zinc-100 text-zinc-500 dark:border-zinc-700/80 dark:bg-zinc-800/60 dark:text-zinc-400">
          <svg
            width="22"
            height="22"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z" />
          </svg>
        </span>
        <h1 className="mt-4 text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
          Secret not found or already burned
        </h1>
        <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">
          This secret has either already been viewed and deleted, expired, or the
          link is invalid.
        </p>
        <div className="mt-6">
          <Link
            href="/"
            className="inline-flex items-center justify-center rounded-xl bg-zinc-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-950 dark:hover:bg-white"
          >
            Create a new secret
          </Link>
        </div>
      </section>
    );
  }

  if (status === "missing_key") {
    return (
      <section className="rounded-2xl border border-amber-500/40 bg-white/90 p-6 text-center shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-10 dark:border-amber-500/30 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-amber-500/40 bg-amber-500/10 text-amber-600 dark:border-amber-500/30 dark:text-amber-400">
          <svg
            width="22"
            height="22"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.9"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" />
            <path d="M12 9v4" />
            <path d="M12 17h.01" />
          </svg>
        </span>
        <h1 className="mt-4 text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
          Decryption key missing from link
        </h1>
        <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">
          This URL is missing or has a truncated{" "}
          <code className="rounded bg-zinc-200 px-1.5 py-0.5 font-mono text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200">
            #key
          </code>{" "}
          fragment. The secret has{" "}
          <strong className="text-zinc-900 dark:text-zinc-200">not</strong> been
          burned — ask the sender for the complete link.
        </p>
        <div className="mt-6">
          <Link
            href="/"
            className="inline-flex items-center justify-center rounded-xl border border-zinc-300 bg-white px-5 py-2.5 text-sm font-medium text-zinc-700 transition-colors hover:border-zinc-400 hover:bg-zinc-50 dark:border-zinc-700/80 dark:bg-zinc-800/80 dark:text-zinc-200 dark:hover:border-zinc-600 dark:hover:bg-zinc-800"
          >
            Go home
          </Link>
        </div>
      </section>
    );
  }

  if (status === "decrypt_error") {
    return (
      <section className="rounded-2xl border border-rose-500/40 bg-white/90 p-6 text-center shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-10 dark:border-rose-500/30 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-rose-500/40 bg-rose-500/10 text-rose-600 dark:border-rose-500/30 dark:text-rose-400">
          <svg
            width="22"
            height="22"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.9"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <circle cx="12" cy="12" r="10" />
            <path d="m15 9-6 6" />
            <path d="m9 9 6 6" />
          </svg>
        </span>
        <h1 className="mt-4 text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
          Could not decrypt secret
        </h1>
        <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">
          {wasBurned
            ? "The encrypted secret was retrieved and permanently deleted from the server, but the decryption key in your link did not match or was corrupted."
            : "The decryption key in your link did not match or was corrupted. The encrypted secret remains stored until its TTL expires."}
        </p>
        <div className="mt-6">
          <Link
            href="/"
            className="inline-flex items-center justify-center rounded-xl bg-zinc-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-950 dark:hover:bg-white"
          >
            Create a new secret
          </Link>
        </div>
      </section>
    );
  }

  if (status === "revealed") {
    return (
      <section className="rounded-2xl border border-zinc-200 bg-white/90 p-6 shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-8 dark:border-zinc-800/90 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 9.9-1" />
              </svg>
            </span>
            <div>
              <h1 className="text-base font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                Secret revealed
              </h1>
              <p className="text-xs text-zinc-600 dark:text-zinc-400">
                {wasBurned
                  ? "Permanently deleted from the server"
                  : "Still available until its TTL expires"}
              </p>
            </div>
          </div>

          {renderStatusBadges({ showPassphrase: hasPassphrase })}
        </div>

        <div className="relative rounded-xl border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-950/90">
          <pre
            className={`max-h-[420px] overflow-auto whitespace-pre-wrap break-words font-mono text-sm leading-relaxed text-zinc-900 dark:text-zinc-100 ${
              isMasked ? "select-none blur-md" : ""
            }`}
          >
            {plaintext}
          </pre>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2">
            <CopyButton
              value={plaintext}
              label="Copy Secret"
              copiedLabel="Copied"
              variant="primary"
            />
            <button
              type="button"
              onClick={() => setIsMasked((prev) => !prev)}
              className="cursor-pointer rounded-lg border border-zinc-300 bg-white px-3.5 py-2 text-sm font-medium text-zinc-700 transition-colors hover:border-zinc-400 hover:bg-zinc-50 dark:border-zinc-700/80 dark:bg-zinc-800/70 dark:text-zinc-200 dark:hover:border-zinc-600 dark:hover:bg-zinc-800"
            >
              {isMasked ? "Show" : "Blur"}
            </button>
          </div>

          <Link
            href="/"
            className="text-sm font-medium text-zinc-600 transition-colors hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
          >
            Send a secret →
          </Link>
        </div>

        <p className="mt-5 border-t border-zinc-200 pt-4 text-xs leading-relaxed text-zinc-500 dark:border-zinc-800/80">
          {wasBurned
            ? "Copy anything you need before closing or refreshing this page. The key has been cleared from your address bar and this secret cannot be viewed again."
            : "This secret was configured to stay available until its TTL expires. Anyone with the full link" +
              (hasPassphrase ? " and passphrase" : "") +
              " can view it until then."}
        </p>
      </section>
    );
  }

  const isRetryingUnlock = status === "unlock_retry" && cachedPayload !== null;

  return (
    <form
      onSubmit={handleReveal}
      noValidate
      className="rounded-2xl border border-zinc-200 bg-white/90 p-6 text-center shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-10 dark:border-zinc-800/90 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40"
    >
      <span
        className={`mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border ${
          requiresPassphrase
            ? "border-sky-500/40 bg-sky-500/10 text-sky-600 dark:border-sky-500/30 dark:text-sky-400"
            : "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:border-emerald-500/30 dark:text-emerald-400"
        }`}
      >
        <svg
          width="22"
          height="22"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          {requiresPassphrase ? (
            <>
              <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </>
          ) : (
            <>
              <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" />
              <path d="M12 8v4" />
              <path d="M12 16h.01" />
            </>
          )}
        </svg>
      </span>

      {(requiresPassphrase || isRetryingUnlock) && (
        <div className="mt-4 flex justify-center">
          {isRetryingUnlock ? (
            renderStatusBadges({ showPassphrase: true })
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-700 dark:border-sky-500/30 dark:text-sky-300">
              Passphrase required
            </span>
          )}
        </div>
      )}

      <h1 className="mt-4 text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
        {isRetryingUnlock
          ? "Enter passphrase to decrypt"
          : "You received an encrypted secret"}
      </h1>
      <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">
        {isRetryingUnlock
          ? wasBurned
            ? "The encrypted secret was fetched and burned on the server, and is held temporarily in this tab so you can retry your passphrase."
            : "The encrypted secret is ready in this tab. Enter the passphrase to decrypt it locally."
          : requiresPassphrase
            ? "Enter the passphrase shared separately. Revealing fetches the encrypted payload once (one-time secrets are burned immediately on the server), while keeping it in this tab if you need to retry a typo."
            : "Clicking reveal fetches the encrypted payload and decrypts it locally in your browser. One-time secrets are permanently deleted immediately on reveal."}
      </p>

      {requiresPassphrase && (
        <div className="mx-auto mt-6 max-w-sm text-left">
          <label
            htmlFor="viewer-passphrase"
            className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
          >
            Passphrase
          </label>
          <div className="relative mt-2">
            <input
              ref={passphraseInputRef}
              id="viewer-passphrase"
              type={showPassphrase ? "text" : "password"}
              value={passphrase}
              onChange={(e) => {
                setPassphrase(e.target.value);
                if (errorMessage) setErrorMessage(null);
              }}
              placeholder="Enter passphrase..."
              autoComplete="off"
              spellCheck={false}
              aria-invalid={Boolean(errorMessage)}
              className="w-full rounded-xl border border-zinc-300 bg-zinc-50 py-2.5 pl-4 pr-16 font-mono text-sm text-zinc-900 placeholder:font-sans placeholder:text-zinc-400 focus:border-sky-500/60 focus:outline-none focus:ring-2 focus:ring-sky-500/20 dark:border-zinc-700/80 dark:bg-zinc-950/90 dark:text-zinc-100 dark:placeholder:text-zinc-600"
            />
            <button
              type="button"
              onClick={() => setShowPassphrase((prev) => !prev)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded-md px-2 py-1 text-xs font-medium text-zinc-500 transition-colors hover:bg-zinc-200 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
              aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
            >
              {showPassphrase ? "Hide" : "Show"}
            </button>
          </div>
        </div>
      )}

      <div className="mt-6">
        <button
          type="submit"
          disabled={status === "loading"}
          className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-emerald-600 px-6 py-3 text-sm font-semibold text-white transition-all hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-white disabled:cursor-not-allowed disabled:opacity-70 dark:bg-emerald-500 dark:text-zinc-950 dark:hover:bg-emerald-400 dark:focus-visible:ring-offset-zinc-900"
        >
          {status === "loading" ? (
            <>
              <span
                className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white dark:border-zinc-950/30 dark:border-t-zinc-950"
                aria-hidden="true"
              />
              {isRetryingUnlock ? "Decrypting..." : "Revealing & Decrypting..."}
            </>
          ) : (
            <>
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0" />
                <circle cx="12" cy="12" r="3" />
              </svg>
              {isRetryingUnlock ? "Unlock Secret" : "Reveal Secret"}
            </>
          )}
        </button>
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="mx-auto mt-5 max-w-md rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-sm text-rose-700 dark:text-rose-300"
        >
          {errorMessage}
        </div>
      )}

      {!isRetryingUnlock && (
        <p className="mt-6 text-xs text-zinc-500">
          Safe from link preview bots — nothing is fetched until you click above.
        </p>
      )}
    </form>
  );
}
