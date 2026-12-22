"use client";

import { useMemo, useState, type FormEvent } from "react";
import {
  DEFAULT_TTL,
  formatDuration,
  MAX_PLAINTEXT_BYTES,
  MAX_TTL_SECONDS,
  MIN_TTL_SECONDS,
  TTL_OPTIONS,
  type TtlOption,
  type TtlUnit,
} from "@/lib/constants";
import { encryptSecret } from "@/lib/crypto";
import { CopyButton } from "./CopyButton";

const TTL_KEYS: TtlOption[] = ["10m", "1h", "24h"];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function SecretCreator() {
  const [plaintext, setPlaintext] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [ttl, setTtl] = useState<TtlOption | "custom">(DEFAULT_TTL);
  const [customValue, setCustomValue] = useState("30");
  const [customUnit, setCustomUnit] = useState<TtlUnit>("minutes");
  const [burnAfterReading, setBurnAfterReading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [shareUrl, setShareUrl] = useState<string | null>(null);
  const [createdTtlSeconds, setCreatedTtlSeconds] = useState<number | null>(null);
  const [createdBurnAfterReading, setCreatedBurnAfterReading] = useState(true);
  const [createdHasPassphrase, setCreatedHasPassphrase] = useState(false);

  const byteLength = useMemo(
    () => new TextEncoder().encode(plaintext).byteLength,
    [plaintext],
  );
  const isOverLimit = byteLength > MAX_PLAINTEXT_BYTES;
  const isEmpty = plaintext.length === 0;

  const effectiveTtlSeconds = useMemo(() => {
    if (ttl !== "custom") return TTL_OPTIONS[ttl].seconds;
    const num = Number(customValue);
    if (!Number.isFinite(num) || num <= 0) return 0;
    const multiplier =
      customUnit === "minutes" ? 60 : customUnit === "hours" ? 3600 : 86400;
    return Math.round(num * multiplier);
  }, [ttl, customValue, customUnit]);

  const isTtlValid =
    effectiveTtlSeconds >= MIN_TTL_SECONDS &&
    effectiveTtlSeconds <= MAX_TTL_SECONDS;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isEmpty || isOverLimit || !isTtlValid || isSubmitting) {
      return;
    }

    setError(null);
    setIsSubmitting(true);

    try {
      const { ciphertext, iv, key, hasPassphrase, kdfSalt } = await encryptSecret(
        plaintext,
        passphrase.length > 0 ? passphrase : undefined,
      );

      const response = await fetch("/api/secrets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify({
          ciphertext,
          iv,
          ttlSeconds: effectiveTtlSeconds,
          burnAfterReading,
          hasPassphrase,
          ...(hasPassphrase && kdfSalt ? { kdfSalt } : {}),
        }),
      });

      const data = (await response.json().catch(() => null)) as
        | {
          id?: string;
          burnAfterReading?: boolean;
          hasPassphrase?: boolean;
          error?: string;
        }
        | null;

      if (!response.ok || !data?.id) {
        throw new Error(data?.error ?? "Could not create secret link.");
      }

      const url = `${window.location.origin}/s/${data.id}#${key}`;
      setShareUrl(url);
      setCreatedTtlSeconds(effectiveTtlSeconds);
      setCreatedBurnAfterReading(data.burnAfterReading ?? burnAfterReading);
      setCreatedHasPassphrase(data.hasPassphrase ?? hasPassphrase);
      setPlaintext("");
      setPassphrase("");
      setShowPassphrase(false);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Something went wrong while encrypting your secret.",
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  function handleReset() {
    setShareUrl(null);
    setCreatedTtlSeconds(null);
    setCreatedBurnAfterReading(true);
    setCreatedHasPassphrase(false);
    setBurnAfterReading(true);
    setPassphrase("");
    setShowPassphrase(false);
    setError(null);
    setPlaintext("");
  }

  if (shareUrl) {
    return (
      <section className="rounded-2xl border border-zinc-200 bg-white/90 p-6 shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-8 dark:border-zinc-800/90 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40">
        <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
              <svg
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M20 6 9 17l-5-5" />
              </svg>
            </span>
            <div>
              <h2 className="text-lg font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                {createdBurnAfterReading ? "One-time link ready" : "Expiring link ready"}
              </h2>
              <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
                Encrypted in your browser.{" "}
                {createdBurnAfterReading ? (
                  <>
                    Expires in{" "}
                    <span className="font-medium text-zinc-900 dark:text-zinc-200">
                      {createdTtlSeconds ? formatDuration(createdTtlSeconds) : "—"}
                    </span>{" "}
                    or immediately after it is revealed once.
                  </>
                ) : (
                  <>
                    Remains viewable multiple times until it expires in{" "}
                    <span className="font-medium text-zinc-900 dark:text-zinc-200">
                      {createdTtlSeconds ? formatDuration(createdTtlSeconds) : "—"}
                    </span>
                    .
                  </>
                )}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${createdBurnAfterReading
                ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:border-amber-500/30 dark:text-amber-300"
                : "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:border-emerald-500/30 dark:text-emerald-300"
                }`}
            >
              {createdBurnAfterReading
                ? "Burn after reading"
                : `Expires in ${createdTtlSeconds ? formatDuration(createdTtlSeconds) : "—"}`}
            </span>

            {createdHasPassphrase && (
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
        </div>

        <label htmlFor="share-url" className="sr-only">
          Shareable secret link
        </label>
        <div className="flex flex-col gap-2.5 sm:flex-row">
          <input
            id="share-url"
            type="text"
            readOnly
            value={shareUrl}
            onFocus={(e) => e.currentTarget.select()}
            className="w-full rounded-xl border border-zinc-300 bg-zinc-50 px-3.5 py-2.5 font-mono text-xs text-zinc-900 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 dark:border-zinc-700/80 dark:bg-zinc-950/90 dark:text-zinc-200"
          />
          <CopyButton
            value={shareUrl}
            label="Copy Link"
            copiedLabel="Link Copied"
            variant="primary"
            className="shrink-0 px-4 py-2.5"
          />
        </div>

        <div className="mt-5 rounded-xl border border-zinc-200 bg-zinc-50 px-4 py-3 text-xs leading-relaxed text-zinc-600 dark:border-zinc-800 dark:bg-zinc-950/60 dark:text-zinc-400">
          {createdHasPassphrase ? (
            <>
              Both the full URL (including{" "}
              <code className="rounded bg-zinc-200 px-1.5 py-0.5 font-mono text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200">
                #fragment
              </code>
              ) and your passphrase are required to decrypt. Send the passphrase over
              a separate channel — neither leaves your browser.
            </>
          ) : (
            <>
              The decryption key lives strictly after the{" "}
              <code className="rounded bg-zinc-200 px-1.5 py-0.5 font-mono text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200">
                #
              </code>{" "}
              fragment and is never sent to our server. Share the full URL. If you
              lose it, this secret cannot be recovered.
            </>
          )}
        </div>

        <div className="mt-6 flex justify-end border-t border-zinc-200 pt-5 dark:border-zinc-800/80">
          <button
            type="button"
            onClick={handleReset}
            className="cursor-pointer rounded-lg border border-zinc-300 bg-white px-4 py-2 text-sm font-medium text-zinc-700 transition-colors hover:border-zinc-400 hover:bg-zinc-50 dark:border-zinc-700/80 dark:bg-zinc-800/70 dark:text-zinc-200 dark:hover:border-zinc-600 dark:hover:bg-zinc-800"
          >
            Create another secret
          </button>
        </div>
      </section>
    );
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="rounded-2xl border border-zinc-200 bg-white/90 p-6 shadow-xl shadow-zinc-200/60 backdrop-blur sm:p-8 dark:border-zinc-800/90 dark:bg-zinc-900/70 dark:shadow-2xl dark:shadow-black/40"
    >
      <div className="flex items-center justify-between gap-2">
        <label
          htmlFor="secret-input"
          className="text-sm font-medium text-zinc-800 dark:text-zinc-200"
        >
          Secret content
        </label>
        <span
          className={`font-mono text-xs ${isOverLimit ? "text-rose-600 dark:text-rose-400" : "text-zinc-500"
            }`}
        >
          {formatBytes(byteLength)} / {formatBytes(MAX_PLAINTEXT_BYTES)}
        </span>
      </div>

      <textarea
        id="secret-input"
        value={plaintext}
        onChange={(e) => {
          setPlaintext(e.target.value);
          if (error) setError(null);
        }}
        placeholder="Paste an API key, password, recovery code, or private note..."
        rows={6}
        spellCheck={false}
        autoComplete="off"
        autoCapitalize="off"
        autoCorrect="off"
        className="mt-2.5 w-full resize-y rounded-xl border border-zinc-300 bg-zinc-50 px-4 py-3 font-mono text-sm leading-relaxed text-zinc-900 placeholder:text-zinc-400 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 dark:border-zinc-800 dark:bg-zinc-950/90 dark:text-zinc-100 dark:placeholder:text-zinc-600"
      />

      <div className="mt-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="passphrase-input"
            className="flex items-center gap-2 text-xs font-medium text-zinc-800 dark:text-zinc-200"
          >
            Passphrase
            <span className="inline-flex items-center rounded-full border border-sky-500/50 bg-sky-500/15 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-sky-700 dark:border-sky-400/50 dark:bg-sky-500/20 dark:text-sky-200">
              Optional
            </span>
          </label>
          <span className="text-xs text-zinc-500">
            Never sent to server (PBKDF2 key wrapping)
          </span>
        </div>

        <div className="relative mt-2">
          <input
            id="passphrase-input"
            type={showPassphrase ? "text" : "password"}
            value={passphrase}
            onChange={(e) => {
              setPassphrase(e.target.value);
              if (error) setError(null);
            }}
            placeholder="Add a second-channel passphrase to protect this link..."
            autoComplete="new-password"
            spellCheck={false}
            className="w-full rounded-xl border border-zinc-300 bg-zinc-50 py-2.5 pl-4 pr-16 font-mono text-sm text-zinc-900 placeholder:font-sans placeholder:text-zinc-400 focus:border-sky-500/60 focus:outline-none focus:ring-2 focus:ring-sky-500/20 dark:border-zinc-800 dark:bg-zinc-950/90 dark:text-zinc-100 dark:placeholder:text-zinc-600"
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

      <div className="mt-6 flex flex-col gap-4">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <span className="block text-xs font-medium text-zinc-600 dark:text-zinc-400">
              Deletion mode
            </span>
            <div
              className="mt-2 inline-flex whitespace-nowrap rounded-xl border border-zinc-200 bg-zinc-100 p-1 dark:border-zinc-800 dark:bg-zinc-950/80"
              role="radiogroup"
              aria-label="Secret deletion mode"
            >
              <button
                type="button"
                role="radio"
                aria-checked={burnAfterReading}
                onClick={() => setBurnAfterReading(true)}
                className={`cursor-pointer rounded-lg px-3.5 py-1.5 text-xs font-medium transition-all ${burnAfterReading
                  ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                  : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                  }`}
              >
                Burn after reading
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={!burnAfterReading}
                onClick={() => setBurnAfterReading(false)}
                className={`cursor-pointer rounded-lg px-3.5 py-1.5 text-xs font-medium transition-all ${!burnAfterReading
                  ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                  : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                  }`}
              >
                Keep until expiry
              </button>
            </div>
          </div>

          <div>
            <span className="block text-xs font-medium text-zinc-600 dark:text-zinc-400">
              Expires after
            </span>
            <div
              className="mt-2 inline-flex whitespace-nowrap rounded-xl border border-zinc-200 bg-zinc-100 p-1 dark:border-zinc-800 dark:bg-zinc-950/80"
              role="radiogroup"
              aria-label="Secret expiration time"
            >
              {TTL_KEYS.map((option) => {
                const selected = ttl === option;
                return (
                  <button
                    key={option}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    onClick={() => setTtl(option)}
                    className={`cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium transition-all ${selected
                      ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                      : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                      }`}
                  >
                    {TTL_OPTIONS[option].label}
                  </button>
                );
              })}
              <button
                type="button"
                role="radio"
                aria-checked={ttl === "custom"}
                onClick={() => setTtl("custom")}
                className={`cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium transition-all ${ttl === "custom"
                  ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                  : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                  }`}
              >
                Custom
              </button>
            </div>

            {ttl === "custom" && (
              <div className="mt-2.5 flex w-0 min-w-full items-center gap-2">
                <input
                  type="number"
                  min={1}
                  step={1}
                  value={customValue}
                  onChange={(e) => {
                    setCustomValue(e.target.value);
                    if (error) setError(null);
                  }}
                  aria-label="Custom expiration duration"
                  className="min-w-0 flex-1 rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs font-medium text-zinc-900 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 dark:border-zinc-800 dark:bg-zinc-950/90 dark:text-zinc-100"
                />
                <select
                  value={customUnit}
                  onChange={(e) => setCustomUnit(e.target.value as TtlUnit)}
                  aria-label="Custom expiration unit"
                  className="min-w-0 flex-1 rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs font-medium text-zinc-900 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 dark:border-zinc-800 dark:bg-zinc-950/90 dark:text-zinc-100"
                >
                  <option value="minutes">Minutes</option>
                  <option value="hours">Hours</option>
                  <option value="days">Days</option>
                </select>
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-col gap-3 border-t border-zinc-200 pt-4 sm:flex-row sm:items-center sm:justify-between dark:border-zinc-800/70">
          <p className="text-xs text-zinc-500">
            {burnAfterReading
              ? "Deletes immediately after the first reveal."
              : "Can be revealed multiple times until the TTL expires."}
          </p>

          <button
            type="submit"
            disabled={isEmpty || isOverLimit || !isTtlValid || isSubmitting}
            className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white transition-all hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-white disabled:cursor-not-allowed disabled:bg-zinc-200 disabled:text-zinc-400 dark:bg-emerald-500 dark:text-zinc-950 dark:hover:bg-emerald-400 dark:focus-visible:ring-offset-zinc-900 dark:disabled:bg-zinc-800 dark:disabled:text-zinc-500"
          >
            {isSubmitting ? (
              <>
                <span
                  className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white dark:border-zinc-950/30 dark:border-t-zinc-950"
                  aria-hidden="true"
                />
                Encrypting...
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
                  <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
                  <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                </svg>
                Encrypt &amp; Generate Link
              </>
            )}
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-sm text-rose-700 dark:text-rose-300"
        >
          {error}
        </div>
      )}
    </form>
  );
}