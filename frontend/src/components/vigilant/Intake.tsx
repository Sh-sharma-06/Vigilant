"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  UploadCloud,
  Link2,
  Loader2,
  Database,
  FileDown,
  ShieldAlert,
  X,
} from "lucide-react";
import jsSHA256 from "js-sha256";
import { useRuns } from "@/lib/vigilant/runs";
import { useVigilant } from "@/lib/vigilant/store";
import { HF_REPO, buildUploadArtifact, guessFormat } from "@/lib/vigilant/data";
import type { HFRepoFile } from "@/lib/vigilant/types";
import { MAX_UPLOAD_BYTES } from "@/lib/vigilant/upload";

const CHUNK = 8 * 1024 * 1024; // 8 MB browser chunks

/* ------------------------------------------------------------------ */
/* Chunked client-side SHA-256 pre-flight                              */
/* ------------------------------------------------------------------ */

async function hashFileChunked(
  file: File,
  onProgress: (done: number, total: number, speed: number) => void,
  signal: { cancelled: boolean }
): Promise<string> {
  const hasher = jsSHA256.create();
  const t0 = performance.now();
  let done = 0;
  while (done < file.size) {
    if (signal.cancelled) throw new Error("cancelled");
    const slice = file.slice(done, Math.min(done + CHUNK, file.size));
    const buf = await slice.arrayBuffer();
    hasher.update(buf);
    done += slice.size;
    const secs = (performance.now() - t0) / 1000;
    onProgress(done, file.size, secs > 0 ? done / secs / 1048576 : 0);
    await new Promise((r) => setTimeout(r, 12)); // yield to UI
  }
  return hasher.hex();
}

/* ------------------------------------------------------------------ */
/* Viewport drop handoff                                               */
/* ------------------------------------------------------------------ */

let pendingDrop: File | null = null;
export function setPendingDrop(f: File | null) {
  pendingDrop = f;
}
function takePendingDrop(): File | null {
  const f = pendingDrop;
  pendingDrop = null;
  return f;
}

/* ------------------------------------------------------------------ */
/* Full intake modal — burgundy liquid glass                           */
/* ------------------------------------------------------------------ */

type Mode = "file" | "url";

export function IntakeModal() {
  const open = useVigilant((s) => s.intakeOpen);
  const setOpen = useVigilant((s) => s.setIntakeOpen);
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-[100] grid place-items-center bg-[#050507]/80 p-4"
      onMouseDown={() => setOpen(false)}
    >
      <div
        className="glass-deep animate-pop w-[min(600px,94vw)] overflow-hidden rounded-3xl text-[#eef0f3]"
        onMouseDown={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Add a model to scan"
      >
        <IntakeBody onClose={() => setOpen(false)} />
      </div>
    </div>
  );
}

function IntakeBody({ onClose }: { onClose: () => void }) {
  const [mode, setMode] = useState<Mode>("file");
  const toast = useVigilant((s) => s.toast);
  const addArtifact = useVigilant((s) => s.addArtifact);
  const select = useVigilant((s) => s.select);

  const [phase, setPhase] = useState<"idle" | "hashing" | "ready">("idle");
  const [prog, setProg] = useState({ done: 0, total: 0, speed: 0 });
  const [sha, setSha] = useState("");
  const [fileName, setFileName] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const cancelRef = useRef({ cancelled: false });
  const [url, setUrl] = useState("https://huggingface.co/acme-labs/invoice-parser-v4");
  const [tree, setTree] = useState<HFRepoFile[] | null>(null);
  const [fetching, setFetching] = useState(false);
  const [sampleTree, setSampleTree] = useState(false);

  const [pendingRun, setPendingRun] = useState(false);
  const [runName, setRunName] = useState("");
  const createRun = useRuns((s) => s.createRun);

  const openNameRunModal = (defaultName: string) => {
    setRunName(defaultName);
    setPendingRun(true);
  };

  const handleFile = useCallback(async (file: File) => {
    cancelRef.current.cancelled = true;
    const signal = { cancelled: false };
    cancelRef.current = signal;
    setSelectedFile(null);
    setFileName(file.name);
    setSha("");
    if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
      setPhase("idle");
      toast({ title: "File cannot be scanned", detail: "Select a nonempty file of up to 16 MiB.", kind: "err" });
      return;
    }
    setPhase("hashing");
    setProg({ done: 0, total: file.size, speed: 0 });
    try {
      const hex = await hashFileChunked(file, (done, total, speed) => {
        if (!signal.cancelled) setProg({ done, total, speed });
      }, signal);
      if (signal.cancelled) return;
      setSha(hex);
      setSelectedFile(file);
      setPhase("ready");
    } catch {
      if (!signal.cancelled) setPhase("idle");
    }
  }, [toast]);

  const fetchTree = useCallback(async () => {
    const m = url.match(/huggingface\.co\/([\w.-]+)\/([\w.-]+)/i);
    if (!m) {
      toast({ title: "Unrecognized URL", detail: "Expected https://huggingface.co/<org>/<repo>", kind: "err" });
      return;
    }
    setFetching(true);
    try {
      const res = await fetch(`/api/v1/workstation/hf-tree?org=${m[1]}&repo=${m[2]}`);
      const data = await res.json();
      setTree(data.files);
      setSampleTree(!data.live);
    } catch {
      setTree(HF_REPO.files);
      setSampleTree(true);
    } finally {
      setFetching(false);
    }
  }, [url, toast]);

  const confirmAndSaveRun = () => {
    if (!pendingRun || !selectedFile) return;
    const finalName = runName.trim() || `Run ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;

    const art = buildUploadArtifact({
      name: fileName,
      format: guessFormat(fileName),
      sizeMB: selectedFile.size / 1048576,
      sha256: sha,
      verdict: "review",
      confidence: "LOW",
    });
    addArtifact({
      ...art,
      source: "upload",
      rootCause: "Waiting for static inspection.",
      findings: [], symbols: [], consts: [], closures: [], opcodes: [], archive: [],
      canaries: [], hooks: [], processTimeline: [],
    }, { file: selectedFile });
    createRun(finalName, [art.id]);
    select(art.id);
    toast({ title: `Run "${finalName}" started`, detail: `Scanning ${fileName}…`, kind: "info" });
    setPendingRun(false);
    onClose();
  };

  useEffect(() => {
    const f = takePendingDrop();
    if (f) void handleFile(f);
  }, [handleFile]);

  return (
    <div>
      <div className="flex items-center gap-2.5 border-b border-white/[0.08] bg-white/[0.03] px-5 py-4">
        <UploadCloud size={16} className="text-[#9ba0f5]" />
        <span className="text-[15px] font-semibold tracking-tight text-[#eef0f3]">
          Add a model to scan
        </span>
        <div className="ml-auto flex items-center gap-2">
          <div className="glass-soft flex rounded-lg p-0.5">
            {(["file", "url"] as Mode[]).map((m) => (
              <button
                key={m}
                onClick={() => setMode(m)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-all duration-200 ${
                  mode === m
                    ? "bg-white/[0.14] text-[#eef0f3] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]"
                    : "text-[#eef0f3]/45 hover:text-[#eef0f3]/80"
                }`}
              >
                {m === "file" ? "Local file" : "HF URL"}
              </button>
            ))}
          </div>
          <button
            className="rounded-md p-1.5 text-[#eef0f3]/45 transition-colors duration-200 hover:bg-white/[0.08] hover:text-[#eef0f3]"
            onClick={onClose}
            aria-label="Close"
          >
            <X size={15} />
          </button>
        </div>
      </div>

      <div className="p-5">
        {mode === "file" ? (
          <div>
            <label
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => { e.preventDefault(); const f = e.dataTransfer.files?.[0]; if (f) handleFile(f); }}
              className="flex cursor-pointer flex-col items-center gap-2.5 rounded-2xl border-2 border-dashed border-white/[0.16] px-4 py-8 transition-all duration-200 hover:border-white/30 hover:bg-white/[0.05]"
            >
              <input type="file" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) handleFile(f); }} />
              {phase === "hashing" ? (
                <Loader2 size={24} className="animate-spin text-[#7c6fe6]" />
              ) : (
                <UploadCloud size={24} className="text-[#eef0f3]/45" />
              )}
              <span className="text-sm font-medium text-[#eef0f3]/90">
                {phase === "hashing" ? "Computing SHA-256 locally…" : "Drop a model file here, or click to browse"}
              </span>
              <span className="max-w-sm text-center text-xs leading-5 text-[#eef0f3]/45">
                Hashed in 8 MB chunks right in your browser — nothing leaves your machine yet.
              </span>
            </label>

            {phase === "hashing" && (
              <div className="animate-fade-in mt-4">
                <div className="mb-1.5 flex justify-between font-mono text-[11.5px] text-[#eef0f3]/50">
                  <span className="truncate">{fileName}</span>
                  <span>
                    {(prog.done / 1048576).toFixed(0)} / {(prog.total / 1048576).toFixed(0)} MB ·{" "}
                    {prog.speed.toFixed(0)} MB/s
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-white/[0.08] shadow-[inset_0_1px_2px_rgba(0,0,0,0.35)]">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-[#5b5fd6] to-[#7c6fe6] shadow-[0_0_12px_rgba(124,111,230,0.5)] transition-[width] duration-100"
                    style={{ width: `${prog.total ? (prog.done / prog.total) * 100 : 0}%` }}
                  />
                </div>
              </div>
            )}

            {phase === "ready" && (
              <div className="glass-soft animate-fade-in mt-4 rounded-2xl p-4">
                <p className="flex items-center gap-2 text-[13px] font-semibold text-[#eef0f3]/90">
                  <ShieldAlert size={13.5} className="text-amber-300" /> Ready to inspect {fileName}
                </p>
                <p className="mt-1.5 break-all font-mono text-[11px] text-[#eef0f3]/45">{sha}</p>
                <div className="mt-3 flex flex-wrap items-center gap-2.5">
                  <button
                    className="btn-liquid inline-flex h-9 items-center gap-1.5 rounded-lg px-4 text-[13px] font-semibold"
                    onClick={() => openNameRunModal(fileName ? `Scan · ${fileName}` : "Local Model Run")}
                  >
                    <FileDown size={14} /> Start scan
                  </button>
                  <span className="text-[11.5px] text-[#eef0f3]/40">
                    The local server inspects SafeTensors and plain Pickle files without loading them.
                  </span>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div>
            <div className="glass-soft flex items-center gap-2 rounded-xl px-3 py-2">
              <Link2 size={14} className="shrink-0 text-[#eef0f3]/40" />
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://huggingface.co/<org>/<repo>"
                className="w-full bg-transparent font-mono text-[12.5px] text-[#eef0f3] outline-none placeholder:text-[#eef0f3]/30"
                aria-label="Hugging Face repository URL"
              />
              <button
                className="btn-liquid inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-xs font-semibold disabled:opacity-50"
                onClick={fetchTree}
                disabled={fetching}
              >
                {fetching ? <Loader2 size={12} className="animate-spin" /> : <Database size={12} />}
                Fetch
              </button>
            </div>

            {tree && (
              <div className="mt-4 space-y-2 text-sm text-[#eef0f3]/70">
                <p>{sampleTree ? "Sample repository preview" : "Repository metadata preview"}</p>
                <p className="text-xs">Download a model file and choose Local File to inspect it.</p>
                <ul className="max-h-56 space-y-1 overflow-y-auto">
                  {tree.map((file) => <li key={file.path} className="truncate font-mono text-xs">{file.path}</li>)}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    
      {pendingRun && (
        <div
          className="fixed inset-0 z-[100] flex items-center justify-center bg-black/55 p-4 backdrop-blur-sm"
          onClick={() => setPendingRun(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Name this run"
            onClick={(e) => e.stopPropagation()}
            className="glass-deep w-full max-w-md rounded-2xl p-5 text-[#eef0f3]"
            style={{
              background: "linear-gradient(145deg, rgba(8, 18, 34, 0.78) 0%, rgba(2, 7, 16, 0.86) 100%)",
              backdropFilter: "blur(18px) url(#lg-filter) saturate(1.55) brightness(1.06)",
              WebkitBackdropFilter: "blur(18px) saturate(1.55) brightness(1.06)",
            }}
          >
            <h3 className="text-[15px] font-semibold tracking-tight text-[#eef0f3]">
              Name this scan run
            </h3>
            <p className="mt-1 text-xs text-[#eef0f3]/55">
              Save this run to track its files in the sidebar Runs dropdown.
            </p>

            <input
              autoFocus
              type="text"
              value={runName}
              onChange={(e) => setRunName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") confirmAndSaveRun();
                if (e.key === "Escape") setPendingRun(false);
              }}
              placeholder="e.g. Qwen2.5 LoRA Audit"
              className="glass-soft mt-4 h-10 w-full rounded-xl px-3 text-sm text-[#eef0f3] outline-none placeholder:text-[#eef0f3]/35 focus:border-sky-400/50"
            />

            <div className="mt-4 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingRun(false)}
                className="btn-glass h-9 rounded-xl px-4 text-xs font-medium text-[#eef0f3]/75"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={confirmAndSaveRun}
                className="btn-glass h-9 rounded-xl border-sky-400/40 bg-sky-500/15 px-4 text-xs font-semibold text-[#eef0f3]"
              >
                Save &amp; Start Scan
              </button>
            </div>
          </div>
        </div>
      )}

      </div>
  );
}
