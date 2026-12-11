import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

function isBlankOrLocal(value: string | undefined): boolean {
  if (!value) return true;
  const trimmed = value.trim().toLowerCase();
  return (
    !trimmed ||
    trimmed === "localhost" ||
    trimmed === "127.0.0.1" ||
    trimmed === "0.0.0.0" ||
    trimmed.includes("://localhost") ||
    trimmed.includes("://127.0.0.1") ||
    trimmed.includes("://0.0.0.0")
  );
}

export async function GET() {
  const apiPort = (process.env.API_PORT || "8000").trim() || "8000";
  const publicHost = (process.env.PUBLIC_HOST || "").trim();

  const runtimeApiUrl = (process.env.RUNTIME_API_URL || "").trim();
  const buildApiUrl = (process.env.NEXT_PUBLIC_API_URL || "").trim();
  const runtimeWsUrl = (process.env.RUNTIME_WS_URL || "").trim();
  const buildWsUrl = (process.env.NEXT_PUBLIC_WS_URL || "").trim();

  const apiUrl = runtimeApiUrl
    ? runtimeApiUrl.replace(/\/+$/, "")
    : !isBlankOrLocal(publicHost)
    ? `http://${publicHost}:${apiPort}/api/v1`
    : !isBlankOrLocal(buildApiUrl)
    ? buildApiUrl.replace(/\/+$/, "")
    : `http://localhost:${apiPort}/api/v1`;

  const wsUrl = runtimeWsUrl
    ? runtimeWsUrl.replace(/\/+$/, "")
    : !isBlankOrLocal(publicHost)
    ? `ws://${publicHost}:${apiPort}`
    : !isBlankOrLocal(buildWsUrl)
    ? buildWsUrl.replace(/\/+$/, "")
    : apiUrl.replace(/^http/, "ws").replace(/\/api\/v1\/?$/, "");

  return NextResponse.json(
    {
      apiUrl,
      wsUrl,
      apiPort,
      publicHost: publicHost || "localhost",
    },
    {
      headers: {
        "Cache-Control": "no-store, max-age=0",
      },
    }
  );
}
