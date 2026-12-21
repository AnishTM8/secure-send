import { NextResponse } from "next/server";
import { NO_CACHE_HEADERS } from "@/lib/constants";
import { consumeSecret } from "@/lib/storage";
import { isValidSecretId } from "@/lib/validation";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function jsonNoCache(body: unknown, status: number, extraHeaders?: Record<string, string>): NextResponse {
  return NextResponse.json(body, {
    status,
    headers: {
      ...NO_CACHE_HEADERS,
      ...extraHeaders,
    },
  });
}

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const { id } = await context.params;

  if (!id || !isValidSecretId(id)) {
    return jsonNoCache({ error: "Secret not found or already burned." }, 404);
  }

  let secret;
  try {
    secret = await consumeSecret(id);
  } catch (error) {
    console.error("[secure-send] Failed to reveal secret:", error instanceof Error ? error.name : "UnknownError");
    return jsonNoCache({ error: "Unable to retrieve secret. Please try again." }, 500);
  }

  if (!secret) {
    return jsonNoCache({ error: "Secret not found or already burned." }, 404);
  }

  return jsonNoCache(
    {
      ciphertext: secret.ciphertext,
      iv: secret.iv,
      burnAfterReading: secret.burnAfterReading,
      hasPassphrase: secret.hasPassphrase,
      ...(secret.hasPassphrase && secret.kdfSalt ? { kdfSalt: secret.kdfSalt } : {}),
      ...(secret.expiresAt ? { expiresAt: secret.expiresAt } : {}),
    },
    200,
  );
}

/**
 * Explicitly disallow GET so accidental link prefetching or crawlers never burn a secret.
 */
export async function GET(): Promise<NextResponse> {
  return jsonNoCache(
    { error: "Method not allowed. Use POST to reveal a secret." },
    405,
    { Allow: "POST" },
  );
}
