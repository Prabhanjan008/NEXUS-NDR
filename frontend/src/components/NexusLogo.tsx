import React from "react";

interface NexusLogoProps {
  className?: string;
  size?: number;
  useImage?: boolean;
}

export const NexusLogo: React.FC<NexusLogoProps> = ({
  className = "h-7 w-7",
  size = 32,
  useImage = false,
}) => {
  if (useImage) {
    return (
      <img
        src="/logo.png"
        alt="NEXUS-NDR Logo"
        width={size}
        height={size}
        className={`object-contain ${className}`}
      />
    );
  }

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 100 100"
      width={size}
      height={size}
      fill="none"
      className={className}
      aria-label="NEXUS AI Cyber Brain Logo"
    >
      <defs>
        <filter id="nexusGlow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="1.5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <linearGradient id="nexusCyanGradient" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#00f0ff" />
          <stop offset="100%" stopColor="#38bdf8" />
        </linearGradient>
      </defs>

      {/* Outer Segmented High-Tech Cyber Ring */}
      <g filter="url(#nexusGlow)">
        <path
          d="M 50 6 A 44 44 0 0 1 94 50"
          stroke="#00f0ff"
          strokeWidth="3.2"
          strokeLinecap="round"
          strokeDasharray="24 8 24 8"
          opacity="0.95"
        />
        <path
          d="M 94 50 A 44 44 0 0 1 50 94"
          stroke="#38bdf8"
          strokeWidth="3.2"
          strokeLinecap="round"
          strokeDasharray="24 8 24 8"
          opacity="0.95"
        />
        <path
          d="M 50 94 A 44 44 0 0 1 6 50"
          stroke="#00f0ff"
          strokeWidth="3.2"
          strokeLinecap="round"
          strokeDasharray="24 8 24 8"
          opacity="0.95"
        />
        <path
          d="M 6 50 A 44 44 0 0 1 50 6"
          stroke="#38bdf8"
          strokeWidth="3.2"
          strokeLinecap="round"
          strokeDasharray="24 8 24 8"
          opacity="0.95"
        />
      </g>

      {/* Brain Hemisphere Outlines (Crisp White/Silver with Cortical Folds) */}
      <path
        d="M 46 22 C 37 22, 33 25, 29 28 C 23 33, 21 40, 21 48 C 21 56, 24 64, 29 70 C 34 76, 39 78, 46 78"
        stroke="#ffffff"
        strokeWidth="3.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M 54 22 C 63 22, 67 25, 71 28 C 77 33, 79 40, 79 48 C 79 56, 76 64, 71 70 C 66 76, 61 78, 54 78"
        stroke="#ffffff"
        strokeWidth="3.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Internal Neural Circuitry Traces (Vibrant Electric Cyan & White) */}
      <g strokeWidth="2.8" strokeLinecap="round" strokeLinejoin="round" filter="url(#nexusGlow)">
        {/* Top Traces */}
        <path d="M 46 28 L 38 34 L 31 34" stroke="#00f0ff" />
        <circle cx="31" cy="34" r="2.4" fill="#00f0ff" />

        <path d="M 54 28 L 62 34 L 69 34" stroke="#00f0ff" />
        <circle cx="69" cy="34" r="2.4" fill="#00f0ff" />

        {/* Upper-Mid Horizontal Data Traces */}
        <path d="M 46 39 L 40 39 L 32 44" stroke="#ffffff" />
        <circle cx="32" cy="44" r="2.4" fill="#ffffff" />

        <path d="M 54 39 L 60 39 L 68 44" stroke="#ffffff" />
        <circle cx="68" cy="44" r="2.4" fill="#ffffff" />

        {/* Center Main Highway Bus Lines */}
        <path d="M 27 50 L 46 50" stroke="#00f0ff" strokeWidth="3.2" />
        <circle cx="27" cy="50" r="2.6" fill="#00f0ff" />

        <path d="M 54 50 L 73 50" stroke="#00f0ff" strokeWidth="3.2" />
        <circle cx="73" cy="50" r="2.6" fill="#00f0ff" />

        {/* Lower-Mid Horizontal Data Traces */}
        <path d="M 46 61 L 40 61 L 32 56" stroke="#ffffff" />
        <circle cx="32" cy="56" r="2.4" fill="#ffffff" />

        <path d="M 54 61 L 60 61 L 68 56" stroke="#ffffff" />
        <circle cx="68" cy="56" r="2.4" fill="#ffffff" />

        {/* Bottom Traces */}
        <path d="M 46 72 L 38 66 L 31 66" stroke="#00f0ff" />
        <circle cx="31" cy="66" r="2.4" fill="#00f0ff" />

        <path d="M 54 72 L 62 66 L 69 66" stroke="#00f0ff" />
        <circle cx="69" cy="66" r="2.4" fill="#00f0ff" />
      </g>
    </svg>
  );
};
