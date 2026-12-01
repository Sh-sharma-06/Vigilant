import type { ReactNode } from "react";
import { VigilantScalesCanvas } from "@/components/vigilant/VigilantScalesCanvas";

export default function DashboardLayout({ children }: { children: ReactNode }) {
  return (
    <div className="relative min-h-screen">
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#010409]"
      >
        <VigilantScalesCanvas />
      </div>
      <div className="relative z-10">      <svg className="pointer-events-none fixed h-0 w-0" aria-hidden="true">
        <defs>
          <filter id="lg-filter-login" x="-20%" y="-20%" width="140%" height="140%">
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.009 0.014"
              numOctaves={1}
              seed={17}
              result="turbulence"
            />
            <feDisplacementMap
              in="SourceGraphic"
              in2="turbulence"
              scale={68}
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
                  <filter id="lg-filter-runs" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur in="SourceGraphic" stdDeviation="6" result="blurred" />
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.010 0.015"
              numOctaves={1}
              seed={23}
              result="turbulence"
            />
            <feDisplacementMap
              in="blurred"
              in2="turbulence"
              scale={46}
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
          {/* VIGILANT_DASH_REFRACT_FILTERS */}
          <filter id="lg-dash" x="-20%" y="-20%" width="140%" height="140%" colorInterpolationFilters="sRGB">
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.0032 0.0038"
              numOctaves={1}
              seed={92}
              result="noise"
            />
            <feGaussianBlur in="noise" stdDeviation="5.5" result="blurred" />
            <feDisplacementMap
              in="SourceGraphic"
              in2="blurred"
              scale={48}
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
          <filter id="lg-dash-rim" x="-30%" y="-30%" width="160%" height="160%" colorInterpolationFilters="sRGB">
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.0044 0.0052"
              numOctaves={1}
              seed={92}
              result="rimNoise"
            />
            <feGaussianBlur in="rimNoise" stdDeviation="4.5" result="rimBlurred" />
            <feDisplacementMap
              in="SourceGraphic"
              in2="rimBlurred"
              scale={105}
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
        </defs>
      </svg>
      {children}</div>
    </div>
  );
}
