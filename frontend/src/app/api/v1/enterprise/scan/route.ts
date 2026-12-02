import { NextResponse } from "next/server";
import { GLOBAL_CORPUS_PATH, ALLOWLIST_PATH, API_KEYS_PATH, readJsonSafe, writeJsonSafe } from "@/lib/vigilant/server-bridge";

export async function POST(req: Request) {
  const body = await req.json().catch(() => ({}));
  if (body?.action === "register_key" && body?.key) {
    const keys = readJsonSafe<any[]>(API_KEYS_PATH, []);
    keys.push({ key_prefix: String(body.key).slice(0, 14), created_at: new Date().toISOString() });
    writeJsonSafe(API_KEYS_PATH, keys);
    return NextResponse.json({ ok: true });
  }

  const policy = (body?.policy as string) ?? "enforce";
  const sha = typeof body?.sha256 === "string" ? body.sha256.toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(sha)) {
    return NextResponse.json({ error: "A valid SHA-256 is required." }, { status: 400 });
  }
  const scanId = `scn_${Date.now().toString(36)}`;

  const corpus = readJsonSafe<any>(GLOBAL_CORPUS_PATH, {});
  const allowlist = readJsonSafe<Record<string, any>>(ALLOWLIST_PATH, {});
  const hit = corpus?.current_records?.[sha]?.record;

  const rawVerdict = hit?.features?.raw_verdict ?? hit?.verdict;
  if (typeof rawVerdict !== "string" || !rawVerdict.trim()) {
    return NextResponse.json({ cache: "MISS", queued: false, error: "No completed inspection exists for this SHA-256." }, { status: 404 });
  }

  return NextResponse.json({
    scan_id: scanId,
    sha256: sha,
    model_name: hit.model_name ?? null,
    policy,
    cache: "HIT",
    verdict: rawVerdict,
    allowlisted: Boolean(allowlist[sha]),
    queued: false,
  }, { headers: { "x-vigilant-scan-id": scanId } });
}
