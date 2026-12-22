import { SecretCreator } from "@/components/SecretCreator";
import { ShellHeader } from "@/components/ShellHeader";

export default function HomePage() {
  return (
    <>
      <ShellHeader />

      <main className="flex-1">
        <div className="mb-8">
          <h1 className="text-3xl font-semibold tracking-tight text-zinc-900 sm:text-4xl dark:text-zinc-100">
            Share a secret securely.
          </h1>
          <p className="mt-2.5 max-w-lg text-sm leading-relaxed text-zinc-600 sm:text-base dark:text-zinc-400">
            Encrypted locally in your browser before upload. Burn it immediately on
            first reveal, or keep it viewable until it expires.
          </p>
        </div>

        <SecretCreator />

        <div className="mt-8 grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-zinc-200 bg-white/70 p-4 dark:border-zinc-800/70 dark:bg-zinc-900/40">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-800 dark:text-zinc-300">
              Client-side only
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-500 dark:text-zinc-500">
              Random 256-bit AES-GCM key and 96-bit IV generated via Web Crypto API.
            </p>
          </div>

          <div className="rounded-xl border border-zinc-200 bg-white/70 p-4 dark:border-zinc-800/70 dark:bg-zinc-900/40">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-800 dark:text-zinc-300">
              Key in #fragment
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-500 dark:text-zinc-500">
              Browsers never send URL fragments to servers, logs, or intermediaries.
            </p>
          </div>

          <div className="rounded-xl border border-zinc-200 bg-white/70 p-4 dark:border-zinc-800/70 dark:bg-zinc-900/40">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-800 dark:text-zinc-300">
              Burn after reading
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-500 dark:text-zinc-500">
              Deletes on first reveal or automatically when your chosen expiration time ends.
            </p>
          </div>
        </div>
      </main>

      <footer className="mt-12 border-t border-zinc-200 pt-6 text-center text-xs text-zinc-500 dark:border-zinc-800/60 dark:text-zinc-600">
        Zero-knowledge architecture &middot; Plaintext and encryption keys never leave
        your device.
      </footer>
    </>
  );
}
