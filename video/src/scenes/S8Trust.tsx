import React from 'react';
import {AbsoluteFill, interpolate, useCurrentFrame} from 'remotion';
import {Environment, Kicker} from '../components';
import {C, clamp, ease, mono, sans} from '../theme';

// Every number is from the repo's README, benchmarks or test suite.
const STATS = [
  {v: 0, suffix: '', label: 'Dependencies', sub: 'Python standard library only'},
  {v: 0, suffix: '', label: 'Code executed', sub: 'never runs, fetches or edits the repo'},
  {v: 100, suffix: '%', label: 'Offline', sub: 'static analysis, no network'},
  {v: 27, suffix: '', label: 'Detection rules', sub: '6 intent categories'},
  {v: 46, suffix: '', label: 'Evasions caught', sub: 'known disguises, each a test'},
  {v: 0, suffix: '', label: 'False-positive highs', sub: 'on 2,809 trusted files'},
  {v: 93.8, suffix: '%', label: 'Line coverage', sub: 'measured with stdlib trace'},
  {v: 265, suffix: '', label: 'Tests', sub: 'Windows & Linux, Python 3.9+'},
];

export const S8Trust: React.FC = () => {
  const frame = useCurrentFrame();
  return (
    <AbsoluteFill>
      <Environment tone={1} intensity={0.6} />
      <AbsoluteFill style={{padding: '100px 130px'}}>
        <Kicker>BUILT TO BE TRUSTED</Kicker>
        <div style={{fontFamily: sans, fontWeight: 800, fontSize: 58, color: C.text, marginTop: 26, lineHeight: 1.15, opacity: ease(frame, 10, 26)}}>
          A tool that reads hostile repos
          <br />
          <span style={{color: C.cyanSoft}}>must never become the attack path.</span>
        </div>
        <div style={{display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 22, marginTop: 56}}>
          {STATS.map((s, i) => {
            const t = ease(frame, 60 + i * 18, 22);
            const val = interpolate(frame, [60 + i * 18, 110 + i * 18], [0, s.v], clamp);
            const shown = s.v % 1 ? val.toFixed(1) : Math.round(val).toString();
            return (
              <div
                key={s.label}
                style={{
                  padding: '26px 28px',
                  borderRadius: 16,
                  background: 'linear-gradient(180deg, rgba(10,26,46,0.88), rgba(5,12,26,0.92))',
                  border: `1px solid ${C.cyan}33`,
                  opacity: t,
                  transform: `translateY(${(1 - t) * 30}px)`,
                }}
              >
                <div style={{fontFamily: sans, fontWeight: 900, fontSize: 64, color: C.cyan, textShadow: `0 0 30px ${C.cyan}66`, lineHeight: 1}}>
                  {shown}
                  {s.suffix}
                </div>
                <div style={{fontFamily: sans, fontWeight: 700, fontSize: 25, color: C.text, marginTop: 14}}>{s.label}</div>
                <div style={{fontFamily: mono, fontSize: 15, color: C.dim, marginTop: 6}}>{s.sub}</div>
              </div>
            );
          })}
        </div>
        <div style={{marginTop: 40, fontFamily: sans, fontSize: 23, color: C.dim, opacity: ease(frame, 260, 24)}}>
          Honest scope: known limits are documented, and the 11 tricks it cannot catch yet run as expected-failure tests.
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
