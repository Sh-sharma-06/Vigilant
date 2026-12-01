"use client";

import { create } from "zustand";

export interface ScanRun {
  id: string;
  name: string;
  createdAt: string;
  artifactIds: string[];
}

interface RunsState {
  runs: ScanRun[];
  activeRunId: string; // "all" or a ScanRun.id
  setActiveRunId: (id: string) => void;
  seedIfEmpty: (allArtifactIds: string[]) => void;
  createRun: (name: string, artifactIds: string[]) => ScanRun;
  attachToRun: (runId: string, artifactIds: string[]) => void;
  deleteRun: (runId: string) => void;
}

const STORAGE_KEY = "vigilant_runs_v1";

function loadRuns(): ScanRun[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveRuns(runs: ScanRun[]) {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(runs));
  } catch {}
}

export const useRuns = create<RunsState>((set, get) => ({
  runs: loadRuns(),
  activeRunId: "all",
  setActiveRunId: (id) => set({ activeRunId: id }),
  seedIfEmpty: (allArtifactIds) => {
    if (get().runs.length > 0 || allArtifactIds.length === 0) return;
    const total = allArtifactIds.length;
    const c1 = Math.max(1, Math.ceil(total / 3));
    const c2 = Math.max(c1, Math.ceil((total * 2) / 3));
    const seeded: ScanRun[] = [
      {
        id: "run-seed-nightly",
        name: "Nightly HF Finetunes",
        createdAt: new Date(Date.now() - 3600_000 * 2).toISOString(),
        artifactIds: allArtifactIds.slice(0, c1),
      },
      {
        id: "run-seed-prod",
        name: "Prod Checkpoint Audit",
        createdAt: new Date(Date.now() - 3600_000 * 8).toISOString(),
        artifactIds: allArtifactIds.slice(c1, c2).length
          ? allArtifactIds.slice(c1, c2)
          : allArtifactIds.slice(0, 1),
      },
      {
        id: "run-seed-lora",
        name: "Vendor LoRA Batch #4",
        createdAt: new Date(Date.now() - 3600_000 * 24).toISOString(),
        artifactIds: allArtifactIds.slice(c2).length
          ? allArtifactIds.slice(c2)
          : allArtifactIds.slice(-1),
      },
    ];
    saveRuns(seeded);
    set({ runs: seeded });
  },
  createRun: (name, artifactIds) => {
    const run: ScanRun = {
      id: `run-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name: name.trim() || `Run ${get().runs.length + 1}`,
      createdAt: new Date().toISOString(),
      artifactIds: Array.from(new Set(artifactIds)),
    };
    const next = [run, ...get().runs];
    saveRuns(next);
    set({ runs: next, activeRunId: run.id });
    return run;
  },
  attachToRun: (runId, artifactIds) => {
    const next = get().runs.map((r) =>
      r.id === runId
        ? { ...r, artifactIds: Array.from(new Set([...r.artifactIds, ...artifactIds])) }
        : r
    );
    saveRuns(next);
    set({ runs: next });
  },
  deleteRun: (runId) => {
    const next = get().runs.filter((r) => r.id !== runId);
    saveRuns(next);
    set((s) => ({
      runs: next,
      activeRunId: s.activeRunId === runId ? "all" : s.activeRunId,
    }));
  },
}));
