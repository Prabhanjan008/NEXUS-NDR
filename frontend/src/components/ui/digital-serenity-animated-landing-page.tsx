import React, { useState, useEffect, useRef } from 'react';
import { ArrowRight, Shield } from 'lucide-react';

interface Ripple {
  id: number;
  x: number;
  y: number;
}

export interface DigitalSerenityProps {
  onEnterConsole?: () => void;
}

const DigitalSerenity: React.FC<DigitalSerenityProps> = ({ onEnterConsole }) => {
  const [mouseGradientStyle, setMouseGradientStyle] = useState({
    left: '50%',
    top: '50%',
    opacity: 0,
  });
  const [ripples, setRipples] = useState<Ripple[]>([]);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      setMouseGradientStyle({ left: `${e.clientX}px`, top: `${e.clientY}px`, opacity: 1 });
    };
    const handleMouseLeave = () => {
      setMouseGradientStyle((prev) => ({ ...prev, opacity: 0 }));
    };
    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseleave', handleMouseLeave);
    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseleave', handleMouseLeave);
    };
  }, []);

  useEffect(() => {
    const handleClick = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && target.closest('button, a')) return;
      const newRipple: Ripple = { id: Date.now() + Math.random(), x: e.clientX, y: e.clientY };
      setRipples((prev) => [...prev, newRipple]);
      window.setTimeout(() => {
        setRipples((prev) => prev.filter((r) => r.id !== newRipple.id));
      }, 950);
    };
    document.addEventListener('click', handleClick);
    return () => document.removeEventListener('click', handleClick);
  }, []);

  const pageStyles = `
    #mouse-gradient-react {
      position: fixed;
      pointer-events: none;
      border-radius: 9999px;
      background-image: radial-gradient(circle, rgba(129, 140, 248, 0.11), rgba(56, 189, 248, 0.05), transparent 70%);
      transform: translate(-50%, -50%);
      will-change: left, top, opacity;
      transition: left 70ms linear, top 70ms linear, opacity 300ms ease-out;
      z-index: 2;
    }
    @keyframes word-appear {
      0% { opacity: 0; transform: translateY(22px) scale(0.94); filter: blur(10px); }
      55% { opacity: 0.88; transform: translateY(5px) scale(0.99); filter: blur(2px); }
      100% { opacity: 1; transform: translateY(0) scale(1); filter: blur(0); }
    }
    @keyframes grid-draw {
      0% { stroke-dashoffset: 1000; opacity: 0; }
      50% { opacity: 0.3; }
      100% { stroke-dashoffset: 0; opacity: 0.15; }
    }
    @keyframes pulse-glow {
      0%, 100% { opacity: 0.14; transform: scale(1); }
      50% { opacity: 0.4; transform: scale(1.15); }
    }
    .word-animate { display: inline-block; margin: 0 0.14em; animation: word-appear 0.7s ease-out both; transition: color 0.3s ease, transform 0.3s ease; }
    .grid-line { stroke: #94a3b8; stroke-width: 0.5; opacity: 0; stroke-dasharray: 5 5; stroke-dashoffset: 1000; animation: grid-draw 2s ease-out forwards; }
    .detail-dot { fill: #cbd5e1; opacity: 0; animation: pulse-glow 3s ease-in-out infinite; }
    .corner-element-animate { position: absolute; width: 40px; height: 40px; border: 1px solid rgba(203, 213, 225, 0.2); animation: word-appear 0.9s ease-out both; }
    .hero-title-glow {
      filter: drop-shadow(0 0 28px rgba(129, 140, 248, 0.55)) drop-shadow(0 0 60px rgba(56, 189, 248, 0.25));
    }
    .hero-underline::after {
      content: '';
      position: absolute;
      bottom: -14px;
      left: 50%;
      transform: translateX(-50%);
      width: 0;
      height: 2px;
      background: linear-gradient(90deg, transparent, #818cf8, #38bdf8, transparent);
      animation: underline-grow 1.5s ease-out forwards;
      animation-delay: 0.7s;
    }
    @keyframes underline-grow { to { width: 78%; } }
    .floating-element-animate { position: absolute; width: 2px; height: 2px; background: #cbd5e1; border-radius: 50%; opacity: 0.35; animation: float 5s ease-in-out infinite; }
    @keyframes float { 0%, 100% { transform: translateY(0) translateX(0); opacity: 0.2; } 50% { transform: translateY(-10px) translateX(4px); opacity: 0.65; } }
    .ripple-effect { position: fixed; width: 8px; height: 8px; border: 1px solid rgba(203, 213, 225, 0.55); border-radius: 50%; transform: translate(-50%, -50%); pointer-events: none; animation: ripple-expand 0.9s ease-out forwards; z-index: 9999; }
    @keyframes ripple-expand { 0% { transform: translate(-50%, -50%) scale(0.5); opacity: 0.7; } 100% { transform: translate(-50%, -50%) scale(4.5); opacity: 0; } }
    @media (prefers-reduced-motion: reduce) {
      .word-animate, .corner-element-animate { opacity: 1 !important; animation: none !important; }
      .grid-line { opacity: 0.15 !important; stroke-dashoffset: 0 !important; animation: none !important; }
    }
  `;

  return (
    <>
      <style>{pageStyles}</style>
      <div
        ref={containerRef}
        className="min-h-screen bg-[#0a1118] text-[#e8eef1] overflow-hidden relative select-none"
        style={{
          fontFamily: "'Urbanist','Avenir Next','Segoe UI Variable Display','Segoe UI',ui-sans-serif,system-ui,sans-serif",
          backgroundImage:
            "radial-gradient(60vmax circle at 10% 10%, rgba(60,130,200,0.30), transparent 60%), radial-gradient(65vmax circle at 90% 90%, rgba(40,160,170,0.22), transparent 60%), radial-gradient(45vmax circle at 85% 15%, rgba(90,140,210,0.16), transparent 60%)",
        }}
      >
        <svg className="absolute inset-0 w-full h-full pointer-events-none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
          <defs>
            <pattern id="gridReactDarkResponsive" width="60" height="60" patternUnits="userSpaceOnUse">
              <path d="M 60 0 L 0 0 0 60" fill="none" stroke="rgba(100, 116, 139, 0.1)" strokeWidth="0.5" />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#gridReactDarkResponsive)" />
          <line x1="0" y1="20%" x2="100%" y2="20%" className="grid-line" style={{ animationDelay: '0.25s' }} />
          <line x1="0" y1="80%" x2="100%" y2="80%" className="grid-line" style={{ animationDelay: '0.5s' }} />
          <line x1="20%" y1="0" x2="20%" y2="100%" className="grid-line" style={{ animationDelay: '0.75s' }} />
          <line x1="80%" y1="0" x2="80%" y2="100%" className="grid-line" style={{ animationDelay: '1.0s' }} />
          <circle cx="20%" cy="20%" r="2" className="detail-dot" style={{ animationDelay: '1.2s' }} />
          <circle cx="80%" cy="20%" r="2" className="detail-dot" style={{ animationDelay: '1.4s' }} />
          <circle cx="20%" cy="80%" r="2" className="detail-dot" style={{ animationDelay: '1.6s' }} />
          <circle cx="80%" cy="80%" r="2" className="detail-dot" style={{ animationDelay: '1.8s' }} />
        </svg>

        <div className="corner-element-animate top-6 left-6" style={{ animationDelay: '1.0s' }}>
          <div className="absolute top-0 left-0 w-2 h-2 bg-slate-300 opacity-30 rounded-full" />
        </div>
        <div className="corner-element-animate top-6 right-6" style={{ animationDelay: '1.15s' }}>
          <div className="absolute top-0 right-0 w-2 h-2 bg-slate-300 opacity-30 rounded-full" />
        </div>
        <div className="corner-element-animate bottom-6 left-6" style={{ animationDelay: '1.3s' }}>
          <div className="absolute bottom-0 left-0 w-2 h-2 bg-slate-300 opacity-30 rounded-full" />
        </div>
        <div className="corner-element-animate bottom-6 right-6" style={{ animationDelay: '1.45s' }}>
          <div className="absolute bottom-0 right-0 w-2 h-2 bg-slate-300 opacity-30 rounded-full" />
        </div>

        <div className="floating-element-animate" style={{ top: '25%', left: '15%' }} />
        <div className="floating-element-animate" style={{ top: '65%', left: '85%', animationDelay: '1.2s' }} />

        <div className="relative z-10 min-h-screen flex flex-col justify-between items-center px-6 py-12 sm:px-10 md:py-16">
          {/* Top Minimal Eyebrow Badge */}
          <div className="text-center">
            <div className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/5 px-4 py-1.5 text-[11px] font-mono uppercase tracking-[0.22em] text-indigo-200">
              <Shield className="w-3.5 h-3.5 text-indigo-400" />
              <span>AI Network Detection &amp; Response</span>
            </div>
          </div>

          {/* Centerpiece: Highly Highlighted Main Title Heading + Clean Subheadings */}
          <div className="text-center max-w-4xl mx-auto relative my-auto">
            <div className="relative inline-block mb-10">
              {/* Soft radial highlight halo behind the main heading */}
              <div
                aria-hidden="true"
                className="pointer-events-none absolute -inset-x-10 -inset-y-6 rounded-full bg-gradient-to-r from-indigo-500/20 via-sky-400/20 to-indigo-500/20 blur-3xl"
              />
              <h1 className="relative inline-block hero-underline">
                <span
                  className="word-animate hero-title-glow text-6xl sm:text-7xl md:text-8xl font-extrabold tracking-tight bg-gradient-to-b from-white via-indigo-100 to-sky-300 bg-clip-text text-transparent"
                  style={{ animationDelay: '0.1s' }}
                >
                  NEXUS-NDR
                </span>
              </h1>
            </div>

            {/* Subheading 1 */}
            <h2 className="text-xl sm:text-2xl md:text-3xl font-light text-slate-200 tracking-wide">
              <span className="word-animate" style={{ animationDelay: '0.35s' }}>See</span>
              <span className="word-animate" style={{ animationDelay: '0.43s' }}>your</span>
              <span className="word-animate" style={{ animationDelay: '0.51s' }}>network</span>
              <span className="word-animate" style={{ animationDelay: '0.59s' }}>clearly.</span>
            </h2>

            {/* Subheading 2 */}
            <p className="mt-3 text-sm sm:text-base md:text-lg font-normal text-slate-400 max-w-2xl mx-auto leading-relaxed">
              <span className="word-animate" style={{ animationDelay: '0.72s' }}>Real-time</span>
              <span className="word-animate" style={{ animationDelay: '0.77s' }}>threat</span>
              <span className="word-animate" style={{ animationDelay: '0.82s' }}>detection,</span>
              <span className="word-animate" style={{ animationDelay: '0.87s' }}>Wi-Fi</span>
              <span className="word-animate" style={{ animationDelay: '0.92s' }}>visibility,</span>
              <span className="word-animate" style={{ animationDelay: '0.97s' }}>and</span>
              <span className="word-animate" style={{ animationDelay: '1.02s' }}>instant</span>
              <span className="word-animate" style={{ animationDelay: '1.07s' }}>defense</span>
              <span className="word-animate" style={{ animationDelay: '1.12s' }}>—</span>
              <span className="word-animate" style={{ animationDelay: '1.17s' }}>all</span>
              <span className="word-animate" style={{ animationDelay: '1.22s' }}>from</span>
              <span className="word-animate" style={{ animationDelay: '1.27s' }}>your</span>
              <span className="word-animate" style={{ animationDelay: '1.32s' }}>laptop.</span>
            </p>

            {/* Next Step CTA -> Goes to Profile Selection */}
            {onEnterConsole && (
              <div
                className="mt-12 flex justify-center"
                style={{ animation: 'word-appear 0.75s ease-out both', animationDelay: '0.9s' }}
              >
                <button
                  type="button"
                  onClick={onEnterConsole}
                  className="group inline-flex items-center gap-3 px-8 py-3.5 rounded-full bg-white text-slate-950 font-semibold text-sm tracking-wide hover:bg-indigo-50 transition-all shadow-[0_0_35px_rgba(129,140,248,0.35)] cursor-pointer"
                >
                  <span>Continue to Profiles</span>
                  <ArrowRight className="w-4 h-4 transition-transform group-hover:translate-x-1" />
                </button>
              </div>
            )}
          </div>

          <div className="text-center">
            <div className="mb-4 w-14 h-px bg-gradient-to-r from-transparent via-slate-300 to-transparent opacity-30 mx-auto" />
            <p className="text-xs font-mono font-light text-slate-400 uppercase tracking-[0.22em]">
              <span className="word-animate" style={{ animationDelay: '1.1s' }}>Real-time</span>
              <span className="word-animate" style={{ animationDelay: '1.2s' }}>intelligence.</span>
              <span className="word-animate" style={{ animationDelay: '1.3s' }}>Zero</span>
              <span className="word-animate" style={{ animationDelay: '1.4s' }}>blind</span>
              <span className="word-animate" style={{ animationDelay: '1.5s' }}>spots.</span>
            </p>
          </div>
        </div>

        <div
          id="mouse-gradient-react"
          className="w-72 h-72 blur-2xl md:w-96 md:h-96 md:blur-3xl"
          style={{
            left: mouseGradientStyle.left,
            top: mouseGradientStyle.top,
            opacity: mouseGradientStyle.opacity,
          }}
        />

        {ripples.map((ripple) => (
          <div key={ripple.id} className="ripple-effect" style={{ left: `${ripple.x}px`, top: `${ripple.y}px` }} />
        ))}
      </div>
    </>
  );
};

export default DigitalSerenity;
