import Link from "next/link";
import { ThemeToggle } from "./ThemeToggle";

export function ShellHeader() {
  return (
    <header className="mb-10 flex items-center justify-between gap-3">
      <Link
        href="/"
        className="group inline-flex items-center gap-2.5 text-zinc-900 transition-opacity hover:opacity-90 dark:text-zinc-100"
      >
        <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-zinc-200 bg-white text-emerald-600 transition-colors group-hover:border-emerald-500/50 dark:border-zinc-800 dark:bg-zinc-900 dark:text-emerald-400 dark:group-hover:border-emerald-500/40">
          <svg
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
          </svg>
        </span>
        <span className="text-base font-semibold tracking-tight">SecureSend</span>
      </Link>

      <div className="flex items-center gap-2">
        <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-200 bg-white/80 px-3 py-1 text-xs font-medium text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/70 dark:text-zinc-400">
          <span
            className="h-1.5 w-1.5 rounded-full bg-emerald-500 dark:bg-emerald-400"
            aria-hidden="true"
          />
          AES-256-GCM
        </span>
        <ThemeToggle />
      </div>
    </header>
  );
}
