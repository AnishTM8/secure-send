import { NextResponse } from "next/server";
import { NO_CACHE_HEADERS } from "@/lib/constants";
import { deleteSecret } from "@/lib/storage";
import { isValidSecretId } from "@/lib/validation";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function jsonNoCache(body: unknown, status: number): NextResponse {
  return NextResponse.json(body, { status, headers: NO_CACHE_HEADERS });
}

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const { id } = await context.params;

  if (!id || !isValidSecretId(id)) {
    return jsonNoCache({ error: "Secret not found or already burned." }, 404);
  }

  try {
    const deleted = await deleteSecret(id);
    if (!deleted) {
      return jsonNoCache({ error: "Secret not found or already burned." }, 404);
    }
    return jsonNoCache({ burned: true }, 200);
  } catch (error) {
    console.error("[secure-send] Failed to burn secret:", error instanceof Error ? error.name : "UnknownError");
    return jsonNoCache({ error: "Unable to burn secret." }, 500);
  }
}