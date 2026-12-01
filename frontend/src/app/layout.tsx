import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { FlashDots } from "@/components/vigilant/FlashDots";

/* Professional type system:
   — Inter: neutral, crisp UI text (industry standard for security tooling)
   — Space Grotesk: distinctive display face for titles & the logo
   — JetBrains Mono: hashes, logs, metrics */
const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});
const mono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-jbmono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Vigilant — AI Model Security",
  description:
    "Scan AI model files for hidden executable code before they ever touch your machine. Pickle VM, Keras AST checks and gVisor sandboxing with plain-English verdicts.",
  icons: {
    icon:
      "data:image/svg+xml," +
      encodeURIComponent(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#8b8cf7" d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z"/></svg>'
      ),
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`${inter.variable} ${mono.variable}`}
    >
      <body className="antialiased">
        {/* Obsidian ambient scene — static painted aurora + flash dots.
            Everything except the tiny dots is static, so the glass panels
            never re-blur moving layers — buttery smooth by design. */}
                <svg className="sr-only" aria-hidden="true" width="0" height="0">
          <defs>
            <filter id="lg-filter" x="-15%" y="-15%" width="130%" height="130%" colorInterpolationFilters="sRGB">
              <feTurbulence type="fractalNoise" baseFrequency="0.0018 0.0022" numOctaves={1} seed={92} result="noise" />
              <feGaussianBlur in="noise" stdDeviation="6" result="blurred" />
              <feDisplacementMap in="SourceGraphic" in2="blurred" scale={32} xChannelSelector="R" yChannelSelector="G" />
            </filter>
          </defs>
        </svg>
        <div aria-hidden className="bg-scene">
          <div className="bg-grid" />
          <div className="bg-aurora" />
          <FlashDots />
          <div className="grain" />
          <div className="bg-vignette" />
        </div>
        {children}
      </body>
    </html>
  );
}
