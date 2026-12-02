export const MAX_UPLOAD_BYTES = 16 * 1024 * 1024;

export type UploadReport = {
  sha256: string;
  format: string;
  verdict: "BENIGN" | "SUSPICIOUS" | "MALICIOUS";
  summary: string;
  confidence?: "HIGH" | "MEDIUM" | "LOW";
  attack_vector?: string;
};
