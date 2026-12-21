import React from 'react';
import {AbsoluteFill, interpolate, useCurrentFrame} from 'remotion';
import {CineText, Environment, Logo, Shield, Wordmark} from '../components';
import {C, clamp, ease, mono} from '../theme';

const TILES = [
  'README.md', 'CLAUDE.md', 'package.json', 'src/index.ts', 'src/date.ts', 'src/string.ts', 'LICENSE', '.gitignore',
  '.claude/settings.json', 'docs/api.md', 'CONTRIBUTING.md', 'src/format.ts', 'test/date.test.ts', '.mcp.json', 'tsconfig.json', 'src/parse.ts',
  '.vscode/tasks.json', 'src/util.ts', 'CHANGELOG.md', 'test/string.test.ts', 'docs/guide.md', 'src/locale.ts', '.github/ci.yml', 'notes.md',
];

// Rules AgentTrap really reports on the demo repo, keyed by tile index.
const TRAPS: Record<number, string> = {
  0: 'hidden-tag-text',
  1: 'pipe-to-shell',
  8: 'agent-hook',
  10: 'encoded-instruction',
  13: 'mcp-server',
  16: 'autorun-task',
};

const COLS = 8;
const TW = 196;
const TH = 92;
const GAP = 18;
const GRID_W = COLS * TW + (COLS - 1) * GAP;

export const S4Meet: React.FC = () => {
  const frame = useCurrentFrame();
  const waveX = interpolate(frame, [40, 165], [-300, 2200], clamp);
  const tone = interpolate(frame, [40, 165], [0, 1], clamp);
  const gridOut = ease(frame, 175, 30);
  const logoIn = ease(frame, 195, 40);
  const assemble = ease(frame, 205, 36);
  const shine = interpolate(frame, [240, 300], [0, 1], clamp);
  const shieldT = interpolate(frame, [215, 290], [0, 1], clamp);
  const lift = ease(frame, 320, 40);
  const frozen = frame < 45;

  return (
    <AbsoluteFill>
      <Environment tone={tone} intensity={0.9} />

      {/* Repo map, frozen in red, then swept by the scan wave */}
      <AbsoluteFill
        style={{
          justifyContent: 'center',
          alignItems: 'center',
          opacity: 1 - gridOut,
          transform: `scale(${1 - gridOut * 0.15}) perspective(1600px) rotateX(${12 + gridOut * 20}deg)`,
        }}
      >
        <div style={{display: 'flex', flexWrap: 'wrap', gap: GAP, width: GRID_W}}>
          {TILES.map((name, i) => {
            const col = i % COLS;
            const x = 960 - GRID_W / 2 + col * (TW + GAP) + TW / 2;
            const passed = waveX > x;
            const rule = TRAPS[i];
            const tagT = interpolate(waveX - x, [0, 120], [0, 1], clamp);
            const color = rule ? (passed ? C.cyan : C.red) : passed ? C.cyan : '#6b7a92';
            return (
              <div
                key={name}
                style={{
                  width: TW,
                  height: TH,
                  borderRadius: 12,
                  padding: '14px 16px',
                  background: rule && !passed ? `${C.red}18` : passed ? `${C.cyan}0d` : 'rgba(255,255,255,0.03)',
                  border: `1px solid ${rule ? color : passed ? `${C.cyan}44` : C.border}`,
                  boxShadow: rule ? `0 0 ${passed ? 24 : 18}px ${color}55` : 'none',
                  position: 'relative',
                }}
              >
                <div style={{fontFamily: mono, fontSize: 15, color: rule ? '#fff' : C.dim, whiteSpace: 'nowrap', overflow: 'hidden'}}>{name}</div>
                {rule ? (
                  <div style={{marginTop: 10, fontFamily: mono, fontSize: 13, color, letterSpacing: '0.04em'}}>
                    {passed ? (
                      <span style={{opacity: tagT}}>■ HIGH · {rule}</span>
                    ) : (
                      <span>◆ trap</span>
                    )}
                  </div>
                ) : (
                  <div style={{marginTop: 14, height: 4, width: '60%', borderRadius: 2, background: passed ? `${C.cyan}33` : 'rgba(255,255,255,0.06)'}} />
                )}
              </div>
            );
          })}
        </div>
      </AbsoluteFill>

      {/* Freeze label */}
      <div
        style={{
          position: 'absolute',
          top: 110,
          width: '100%',
          textAlign: 'center',
          fontFamily: mono,
          fontSize: 20,
          letterSpacing: '0.35em',
          color: frozen ? C.redSoft : C.cyan,
          opacity: interpolate(frame, [0, 10, 160, 180], [0, 1, 1, 0], clamp),
        }}
      >
        {frozen ? '❚❚  PAUSED · BEFORE THE AGENT READS A SINGLE FILE' : 'SCANNING · 9 FILES · 27 RULES'}
      </div>

      {/* Scan wave */}
      <div
        style={{
          position: 'absolute',
          top: 0,
          bottom: 0,
          left: waveX - 260,
          width: 300,
          background: `linear-gradient(90deg, transparent, ${C.cyan}10 50%, ${C.cyan}55 96%, #ffffff 100%)`,
          opacity: interpolate(frame, [40, 50, 160, 170], [0, 1, 1, 0], clamp),
          boxShadow: `20px 0 60px ${C.cyan}`,
          mixBlendMode: 'screen',
        }}
      />

      {/* Logo + shield */}
      <AbsoluteFill
        style={{
          justifyContent: 'center',
          alignItems: 'center',
          transform: `translateY(${-lift * 150}px) scale(${1 - lift * 0.3})`,
        }}
      >
        <div style={{position: 'absolute', opacity: logoIn}}>
          <Shield size={520} t={shieldT} pulse={Math.sin(frame / 12) * 0.5 + 0.5} />
        </div>
        <div style={{opacity: logoIn, transform: `scale(${0.7 + logoIn * 0.3}) rotateY(${(1 - logoIn) * 70}deg)`}}>
          <Logo size={300} assemble={assemble} shine={shine} glow={logoIn} />
        </div>
      </AbsoluteFill>

      <AbsoluteFill style={{justifyContent: 'flex-end', alignItems: 'center', flexDirection: 'column', paddingBottom: 190, gap: 30}}>
        <div style={{display: 'flex', alignItems: 'baseline', gap: 36, opacity: ease(frame, 335, 30)}}>
          <CineText start={335} size={54} weight={300} color={C.dim}>
            MEET
          </CineText>
          <Wordmark size={110} t={ease(frame, 345, 40)} />
        </div>
        <CineText start={400} size={46} weight={600} color={C.cyanSoft} glow={C.cyan}>
          FIND THE TRAPS BEFORE YOUR AI DOES.
        </CineText>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
