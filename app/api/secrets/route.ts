import { randomBytes } from "node:crypto";
import { NextResponse } from "next/server";
import { NO_CACHE_HEADERS, TTL_OPTIONS } from "@/lib/constants";
import { saveSecret } from "@/lib/storage";
import { validateCreateSecretPayload } from "@/lib/validation";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function jsonNoCache(body: unknown, status: number): NextResponse {
  return NextResponse.json(body, {
    status,
    headers: NO_CACHE_HEADERS,
  });
}

export async function POST(request: Request): Promise<NextResponse> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return jsonNoCache({ error: "Content-Type must be application/json." }, 415);
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return jsonNoCache({ error: "Invalid JSON body." }, 400);
  }

  const validation = validateCreateSecretPayload(body);
  if (!validation.ok) {
    return jsonNoCache({ error: validation.error }, 400);
  }

  const { ciphertext, iv, ttl, burnAfterReading, hasPassphrase, kdfSalt } = validation.data;
  const ttlSeconds = TTL_OPTIONS[ttl].seconds;
  const id = randomBytes(16).toString("base64url");
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();

  try {
    await saveSecret(
      id,
      {
        ciphertext,
        iv,
        burnAfterReading,
        hasPassphrase,
        ...(hasPassphrase && kdfSalt ? { kdfSalt } : {}),
        expiresAt,
      },
      ttlSeconds,
    );
  } catch (error) {
    console.error("[secure-send] Failed to store secret:", error instanceof Error ? error.name : "UnknownError");
    return jsonNoCache({ error: "Unable to store secret. Please try again." }, 500);
  }

  return jsonNoCache({ id, expiresAt, burnAfterReading, hasPassphrase }, 201);
}
