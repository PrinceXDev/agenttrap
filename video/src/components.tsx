import React from 'react';
import {
  AbsoluteFill,
  interpolate,
  interpolateColors,
  random,
  useCurrentFrame,
} from 'remotion';
import {C, clamp, ease, mono, sans} from './theme';

/* ---------- Environment ---------- */

/**
 * Shared 3D environment: perspective floor grid, volumetric light, particles, vignette.
 * `tone` blends the lighting from threat red (0) to defense cyan (1).
 */
export const Environment: React.FC<{
  tone: number;
  intensity?: number;
  grid?: boolean;
}> = ({tone, intensity = 1, grid = true}) => {
  const frame = useCurrentFrame();
  const accent = interpolateColors(tone, [0, 1], [C.red, C.cyan]);
  const accent2 = interpolateColors(tone, [0, 1], ['#7f1d1d', C.deepBlue]);

  const particles = new Array(70).fill(0).map((_, i) => {
    const x = random(`px${i}`) * 1920;
    const speed = 0.15 + random(`ps${i}`) * 0.5;
    const y = (random(`py${i}`) * 1180 - frame * speed) % 1180;
    const size = 1 + random(`pz${i}`) * 2.6;
    const tw = 0.35 + 0.65 * Math.abs(Math.sin(frame / 40 + i));
    return {x, y: y < -50 ? y + 1180 : y, size, o: tw * (0.25 + random(`po${i}`) * 0.5)};
  });

  return (
    <AbsoluteFill style={{background: C.black, overflow: 'hidden'}}>
      <AbsoluteFill
        style={{
          background: `radial-gradient(ellipse 90% 70% at 50% 40%, ${C.navy} 0%, ${C.black} 70%)`,
        }}
      />
      {/* Volumetric light from above */}
      <AbsoluteFill
        style={{
          background: `radial-gradient(ellipse 45% 55% at 50% -5%, ${accent}${hexA(0.22 * intensity)} 0%, transparent 70%)`,
          filter: 'blur(20px)',
        }}
      />
      <AbsoluteFill
        style={{
          background: `radial-gradient(ellipse 60% 40% at 50% 110%, ${accent2}${hexA(0.55 * intensity)} 0%, transparent 70%)`,
        }}
      />
      {grid ? (
        <div
          style={{
            position: 'absolute',
            left: -960,
            right: -960,
            top: 640,
            height: 900,
            transform: 'perspective(700px) rotateX(72deg)',
            transformOrigin: '50% 0%',
            backgroundImage: `linear-gradient(${accent}5a 1px, transparent 1px), linear-gradient(90deg, ${accent}5a 1px, transparent 1px)`,
            backgroundSize: '80px 80px',
            backgroundPosition: `0px ${(frame * 1.2) % 80}px`,
            maskImage: 'linear-gradient(to bottom, transparent 0%, black 25%, black 60%, transparent 100%)',
            WebkitMaskImage: 'linear-gradient(to bottom, transparent 0%, black 25%, black 60%, transparent 100%)',
            opacity: 0.55 * intensity,
          }}
        />
      ) : null}
      {particles.map((p, i) => (
        <div
          key={i}
          style={{
            position: 'absolute',
            left: p.x,
            top: p.y,
            width: p.size,
            height: p.size,
            borderRadius: '50%',
            background: i % 5 === 0 ? '#ffffff' : accent,
            opacity: p.o * intensity,
            boxShadow: `0 0 ${p.size * 4}px ${accent}`,
          }}
        />
      ))}
      <Vignette />
    </AbsoluteFill>
  );
};

export const Vignette: React.FC<{strength?: number}> = ({strength = 0.85}) => (
  <AbsoluteFill
    style={{
      background: `radial-gradient(ellipse 75% 70% at 50% 50%, transparent 55%, rgba(0,0,0,${strength}) 100%)`,
      pointerEvents: 'none',
    }}
  />
);

/** Two-digit alpha hex for a 0..1 value. */
export const hexA = (a: number) =>
  Math.round(Math.max(0, Math.min(1, a)) * 255)
    .toString(16)
    .padStart(2, '0');

/* ---------- Typography ---------- */

export const CineText: React.FC<{
  children: React.ReactNode;
  start: number;
  end?: number;
  size?: number;
  color?: string;
  glow?: string;
  weight?: number;
  style?: React.CSSProperties;
}> = ({children, start, end = 1e9, size = 96, color = C.text, glow, weight = 800, style}) => {
  const frame = useCurrentFrame();
  const t = ease(frame, start, 28);
  const out = ease(frame, end - 18, 18);
  const o = t * (1 - out);
  return (
    <div
      style={{
        fontFamily: sans,
        fontWeight: weight,
        fontSize: size,
        color,
        letterSpacing: `${interpolate(t, [0, 1], [0.42, 0.08])}em`,
        opacity: o,
        filter: `blur(${(1 - t) * 14 + out * 10}px)`,
        transform: `scale(${interpolate(t, [0, 1], [1.06, 1]) + out * 0.03})`,
        textShadow: glow ? `0 0 30px ${glow}, 0 0 80px ${glow}66` : undefined,
        textAlign: 'center',
        whiteSpace: 'nowrap',
        ...style,
      }}
    >
      {children}
    </div>
  );
};

export const Kicker: React.FC<{children: React.ReactNode; color?: string; start?: number}> = ({
  children,
  color = C.cyan,
  start = 0,
}) => {
  const frame = useCurrentFrame();
  const t = ease(frame, start, 20);
  return (
    <div
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 14,
        fontFamily: mono,
        fontSize: 22,
        letterSpacing: '0.32em',
        color,
        opacity: t,
        transform: `translateY(${(1 - t) * 12}px)`,
      }}
    >
      <span style={{width: 40 * t, height: 2, background: color, boxShadow: `0 0 10px ${color}`}} />
      {children}
    </div>
  );
};

/* ---------- Windows ---------- */

export const Window: React.FC<{
  title: string;
  children: React.ReactNode;
  style?: React.CSSProperties;
  accent?: string;
  bodyStyle?: React.CSSProperties;
}> = ({title, children, style, accent = C.cyan, bodyStyle}) => (
  <div
    style={{
      background: 'linear-gradient(180deg, rgba(13,22,40,0.94), rgba(6,12,24,0.96))',
      border: `1px solid ${C.border}`,
      borderRadius: 16,
      boxShadow: `0 40px 120px rgba(0,0,0,0.7), 0 0 0 1px rgba(255,255,255,0.03) inset, 0 0 60px ${accent}14`,
      overflow: 'hidden',
      ...style,
    }}
  >
    <div
      style={{
        height: 46,
        display: 'flex',
        alignItems: 'center',
        padding: '0 18px',
        gap: 9,
        borderBottom: `1px solid ${C.border}`,
        background: 'rgba(255,255,255,0.025)',
      }}
    >
      {['#ff5f57', '#febc2e', '#28c840'].map((c) => (
        <span key={c} style={{width: 13, height: 13, borderRadius: 7, background: c, opacity: 0.85}} />
      ))}
      <span style={{flex: 1, textAlign: 'center', fontFamily: mono, fontSize: 17, color: C.dim, marginRight: 60}}>
        {title}
      </span>
    </div>
    <div style={{position: 'relative', ...bodyStyle}}>{children}</div>
  </div>
);

/* ---------- Brand ---------- */

/**
 * AgentTrap mark redrawn as vector: four chamfered corner brackets around a folded document.
 * `shine` (0..1) sweeps a metallic highlight across the brackets.
 */
export const Logo: React.FC<{
  size: number;
  shine?: number;
  assemble?: number;
  glow?: number;
  color?: string;
}> = ({size, shine = 0, assemble = 1, glow = 1, color = C.cyan}) => {
  const spread = (1 - assemble) * 26;
  const bracket = 'M10 38 L10 22 L22 10 L38 10 L38 18 L26 18 L18 26 L18 38 Z';
  const sx = interpolate(shine, [0, 1], [-60, 160]);
  const u = React.useId().replace(/:/g, '');
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      style={{overflow: 'visible', filter: `drop-shadow(0 0 ${18 * glow}px ${color}aa) drop-shadow(0 0 ${50 * glow}px ${color}55)`}}
    >
      <defs>
        <linearGradient id={`metal${u}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#a5f3fc" />
          <stop offset="0.45" stopColor={color} />
          <stop offset="1" stopColor="#0e7490" />
        </linearGradient>
        <linearGradient id={`sheen${u}`} gradientUnits="userSpaceOnUse" x1={sx - 20} y1="0" x2={sx + 20} y2="40">
          <stop offset="0" stopColor="#ffffff" stopOpacity="0" />
          <stop offset="0.5" stopColor="#ffffff" stopOpacity="0.95" />
          <stop offset="1" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
        <linearGradient id={`doc${u}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#1e40af" />
          <stop offset="1" stopColor="#0b1a4a" />
        </linearGradient>
      </defs>
      {[
        {r: 0, dx: -1, dy: -1},
        {r: 90, dx: 1, dy: -1},
        {r: 180, dx: 1, dy: 1},
        {r: 270, dx: -1, dy: 1},
      ].map(({r, dx, dy}) => (
        <g key={r} transform={`translate(${dx * spread} ${dy * spread}) rotate(${r} 50 50)`}>
          <path d={bracket} fill={`url(#metal${u})`} />
          <path d={bracket} fill={`url(#sheen${u})`} />
        </g>
      ))}
      <g opacity={assemble}>
        <path d="M30 31 L54 25 L54 39 L70 39 L70 66 L30 76 Z" fill={`url(#doc${u})`} stroke={color} strokeWidth="0.8" />
        <path d="M57 26 L69 37 L57 37 Z" fill={`url(#metal${u})`} />
        {[46, 54, 62].map((y) => (
          <path key={y} d={`M38 ${y + 3} L42 ${y} L63 ${y - 3.5} L59 ${y - 0.5} Z`} fill={color} opacity="0.85" />
        ))}
      </g>
    </svg>
  );
};

export const Wordmark: React.FC<{size: number; t?: number}> = ({size, t = 1}) => (
  <div
    style={{
      fontFamily: sans,
      fontWeight: 900,
      fontSize: size,
      letterSpacing: `${interpolate(t, [0, 1], [0.6, 0.16])}em`,
      background: 'linear-gradient(180deg, #ffffff 0%, #c7f6ff 45%, #22d3ee 75%, #0e7490 100%)',
      WebkitBackgroundClip: 'text',
      backgroundClip: 'text',
      color: 'transparent',
      filter: `drop-shadow(0 0 24px ${C.cyan}66)`,
      opacity: t,
      whiteSpace: 'nowrap',
    }}
  >
    AGENTTRAP
  </div>
);

/** Shield outline that draws itself; `t` 0..1. */
export const Shield: React.FC<{size: number; t: number; color?: string; pulse?: number}> = ({
  size,
  t,
  color = C.cyan,
  pulse = 0,
}) => {
  const d = 'M50 4 L90 18 L90 50 C90 74 72 90 50 98 C28 90 10 74 10 50 L10 18 Z';
  const len = 330;
  const u = React.useId().replace(/:/g, '');
  return (
    <svg width={size} height={size * 1.0} viewBox="0 0 100 102" style={{overflow: 'visible'}}>
      <defs>
        <radialGradient id={`shieldFill${u}`} cx="50%" cy="45%" r="60%">
          <stop offset="0" stopColor={color} stopOpacity={0.16 + pulse * 0.1} />
          <stop offset="1" stopColor={color} stopOpacity="0.02" />
        </radialGradient>
      </defs>
      <path d={d} fill={`url(#shieldFill${u})`} opacity={t} />
      <path
        d={d}
        fill="none"
        stroke={color}
        strokeWidth={1.1}
        strokeDasharray={len}
        strokeDashoffset={len * (1 - t)}
        style={{filter: `drop-shadow(0 0 4px ${color}) drop-shadow(0 0 12px ${color})`}}
      />
      <path
        d="M50 12 L82 23 L82 50 C82 69 68 82 50 89 C32 82 18 69 18 50 L18 23 Z"
        fill="none"
        stroke={color}
        strokeOpacity={0.35}
        strokeWidth={0.5}
        strokeDasharray={len}
        strokeDashoffset={len * (1 - t)}
      />
    </svg>
  );
};

/* ---------- Narration captions ---------- */

export type Cue = {from: number; to: number; text: string};

export const Captions: React.FC<{cues: Cue[]}> = ({cues}) => {
  const frame = useCurrentFrame();
  const cue = cues.find((c) => frame >= c.from && frame < c.to);
  if (!cue) return null;
  const o = Math.min(
    interpolate(frame, [cue.from, cue.from + 10], [0, 1], clamp),
    interpolate(frame, [cue.to - 10, cue.to], [1, 0], clamp),
  );
  return (
    <AbsoluteFill style={{justifyContent: 'flex-end', alignItems: 'center', paddingBottom: 54, pointerEvents: 'none'}}>
      <div
        style={{
          fontFamily: sans,
          fontWeight: 500,
          fontSize: 31,
          color: 'rgba(240,246,255,0.94)',
          letterSpacing: '0.01em',
          padding: '12px 30px',
          borderRadius: 10,
          background: 'linear-gradient(90deg, transparent, rgba(2,6,14,0.72) 12%, rgba(2,6,14,0.72) 88%, transparent)',
          opacity: o,
          transform: `translateY(${(1 - o) * 8}px)`,
          textShadow: '0 2px 12px rgba(0,0,0,0.9)',
          maxWidth: 1760,
          textAlign: 'center',
        }}
      >
        {cue.text}
      </div>
    </AbsoluteFill>
  );
};

/** Fades a whole scene in from and out to black. */
export const SceneFade: React.FC<{dur: number; children: React.ReactNode; inLen?: number; outLen?: number}> = ({
  dur,
  children,
  inLen = 14,
  outLen = 14,
}) => {
  const frame = useCurrentFrame();
  const o = Math.min(
    interpolate(frame, [0, inLen], [0, 1], clamp),
    interpolate(frame, [dur - outLen, dur], [1, 0], clamp),
  );
  return <AbsoluteFill style={{opacity: o}}>{children}</AbsoluteFill>;
};

export const Chip: React.FC<{children: React.ReactNode; color?: string; style?: React.CSSProperties}> = ({
  children,
  color = C.cyan,
  style,
}) => (
  <span
    style={{
      display: 'inline-block',
      fontFamily: mono,
      fontSize: 17,
      padding: '5px 12px',
      borderRadius: 7,
      color,
      background: `${color}14`,
      border: `1px solid ${color}55`,
      whiteSpace: 'nowrap',
      ...style,
    }}
  >
    {children}
  </span>
);

export const SevBadge: React.FC<{sev: 'HIGH' | 'MEDIUM' | 'LOW'; style?: React.CSSProperties}> = ({sev, style}) => {
  const color = sev === 'HIGH' ? C.red : sev === 'MEDIUM' ? C.amber : C.green;
  return (
    <span
      style={{
        fontFamily: mono,
        fontWeight: 700,
        fontSize: 16,
        letterSpacing: '0.12em',
        padding: '4px 10px',
        borderRadius: 6,
        color,
        background: `${color}1f`,
        border: `1px solid ${color}77`,
        ...style,
      }}
    >
      {sev}
    </span>
  );
};
