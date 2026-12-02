import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { MAX_UPLOAD_BYTES } from "@/lib/vigilant/upload";

export const runtime = "nodejs";
const runPython = promisify(execFile);
const failure = (error: string, status: number) => Response.json({ error }, { status });

export async function POST(req: Request) {
  if (req.headers.get("content-type") !== "application/octet-stream" || !req.body) {
    return failure("Select a local model file to inspect.", 400);
  }

  const script = [process.cwd(), path.dirname(process.cwd())]
    .map((directory) => path.join(directory, "scan_upload.py"))
    .find((candidate) => existsSync(candidate));
  if (!script) return failure("The local Vigilant scanner is unavailable.", 503);

  let directory: string | undefined;
  try {
    const chunks: Uint8Array[] = [];
    const reader = req.body.getReader();
    let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_UPLOAD_BYTES) {
          await reader.cancel();
          return failure("The dashboard accepts files up to 16 MiB. Use the CLI for larger files.", 413);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    if (!size) return failure("The selected file is empty.", 400);

    directory = await mkdtemp(path.join(tmpdir(), "vigilant-upload-"));
    const artifact = path.join(directory, "artifact.bin");
    await writeFile(artifact, Buffer.concat(chunks, size));
    const python = process.env.VIGILANT_PYTHON || (process.platform === "win32" ? "python" : "python3");
    const { stdout } = await runPython(python, ["-B", script, artifact], {
      cwd: path.dirname(script),
      timeout: 15_000,
      maxBuffer: 1024 * 1024,
      signal: req.signal,
    });
    return Response.json(JSON.parse(stdout));
  } catch {
    return failure("Static inspection did not complete. Try again or use the CLI.", 503);
  } finally {
    if (directory) await rm(directory, { recursive: true, force: true }).catch(() => undefined);
  }
}
