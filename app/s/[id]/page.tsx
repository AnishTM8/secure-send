import type { Metadata } from "next";
import { SecretViewer } from "@/components/SecretViewer";
import { ShellHeader } from "@/components/ShellHeader";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Encrypted Secret — SecureSend",
  description: "Click to reveal this encrypted secret locally in your browser.",
  referrer: "no-referrer",
  robots: {
    index: false,
    follow: false,
    noarchive: true,
  },
};

export default async function SecretPage(props: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await props.params;

  return (
    <>
      <ShellHeader />

      <main className="flex-1">
        <SecretViewer id={id} />
      </main>

      <footer className="mt-12 border-t border-zinc-200 pt-6 text-center text-xs text-zinc-500 dark:border-zinc-800/60 dark:text-zinc-600">
        Zero-knowledge architecture &middot; Decryption happens exclusively in your
        browser.
      </footer>
    </>
  );
}
