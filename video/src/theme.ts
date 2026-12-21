import {loadFont as loadInter} from '@remotion/google-fonts/Inter';
import {loadFont as loadMono} from '@remotion/google-fonts/JetBrainsMono';
import {Easing, interpolate} from 'remotion';

export const sans = loadInter('normal', {
  weights: ['300', '400', '500', '600', '700', '800', '900'],
  subsets: ['latin'],
}).fontFamily;

export const mono = loadMono('normal', {
  weights: ['400', '500', '700'],
  subsets: ['latin'],
}).fontFamily;

export const C = {
  black: '#02040a',
  navy: '#060e1c',
  panel: 'rgba(10, 20, 38, 0.82)',
  border: 'rgba(120, 170, 220, 0.16)',
  cyan: '#22d3ee',
  cyanSoft: '#67e8f9',
  blue: '#3b82f6',
  deepBlue: '#1e3a8a',
  red: '#ff3b4e',
  redSoft: '#ff7a86',
  amber: '#fbbf24',
  green: '#34d399',
  text: '#e8eef7',
  dim: '#8494ab',
  faint: '#4a5870',
};

export const FPS = 30;

// Scene lengths in frames. Total = 5400 frames = 3:00 at 30 fps.
export const SCENES = [
  {id: 'threat', dur: 540},
  {id: 'problem', dur: 540},
  {id: 'attack', dur: 540},
  {id: 'meet', dur: 540},
  {id: 'how', dur: 720},
  {id: 'demo', dur: 900},
  {id: 'defense', dur: 720},
  {id: 'trust', dur: 540},
  {id: 'final', dur: 360},
] as const;

export const sceneStart = (id: (typeof SCENES)[number]['id']) => {
  let t = 0;
  for (const s of SCENES) {
    if (s.id === id) return t;
    t += s.dur;
  }
  throw new Error(id);
};

export const TOTAL_FRAMES = SCENES.reduce((a, s) => a + s.dur, 0);

const clamp = {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'} as const;

/** 0 → 1 over [start, start + len] with a smooth ease. */
export const ease = (frame: number, start: number, len = 20) =>
  interpolate(frame, [start, start + len], [0, 1], {
    ...clamp,
    easing: Easing.bezier(0.22, 1, 0.36, 1),
  });

/** Fade in at `start`, fade out ending at `end`. */
export const window01 = (frame: number, start: number, end: number, len = 15) =>
  Math.min(ease(frame, start, len), 1 - ease(frame, end - len, len));

export const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
export {clamp};
