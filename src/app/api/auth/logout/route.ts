import { noStore, sessionCookie } from "@/lib/auth";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  return Response.json({ ok: true }, { headers: { ...noStore, "Set-Cookie": sessionCookie("", request, true) } });
}
