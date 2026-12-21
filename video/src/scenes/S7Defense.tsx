import React from 'react';
import {AbsoluteFill, interpolate, useCurrentFrame} from 'remotion';
import {CineText, Environment, Kicker, Logo, Shield} from '../components';
import {C, clamp, ease, mono, sans} from '../theme';

const CX = 960;
const CY = 520;

type Node = {
  x: number;
  y: number;
  at: number;
  tag: string;
  title: string;
  body: React.ReactNode;
};

const Mono: React.FC<{children: React.ReactNode; c?: string}> = ({children, c = C.text}) => (
  <div style={{fontFamily: mono, fontSize: 17, color: c, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis'}}>{children}</div>
);

const NODES: Node[] = [
  {
    x: 95,
    y: 180,
    at: 40,
    tag: 'DEVELOPERS',
    title: 'Scan before you open',
    body: (
      <>
        <Mono c={C.dim}>
          <span style={{color: C.green}}>$</span> python -m agenttrap ./unknown-repo --reveal
        </Mono>
        <Mono>
          Safe to open with an AI agent? <span style={{color: C.red, fontWeight: 700}}>NO</span>
        </Mono>
      </>
    ),
  },
  {
    x: 1305,
    y: 180,
    at: 130,
    tag: 'GITHUB ACTIONS',
    title: 'Block dangerous pull requests',
    body: (
      <>
        <Mono>
          <span style={{color: C.red}}>✕</span> AgentTrap / scan <span style={{color: C.dim}}>— failing after 4s</span>
        </Mono>
        <Mono c={C.dim}>hidden-tag-text · README.md:1 · SARIF uploaded</Mono>
        <Mono c={C.redSoft}>Merging is blocked</Mono>
      </>
    ),
  },
  {
    x: 95,
    y: 640,
    at: 220,
    tag: 'MCP SERVER',
    title: 'Agents request their own scans',
    body: (
      <>
        <Mono c={C.cyanSoft}>scan_path · scan_text · explain_rule</Mono>
        <Mono c={C.dim}>Answers never repeat the hidden text.</Mono>
      </>
    ),
  },
  {
    x: 1305,
    y: 640,
    at: 310,
    tag: 'AGENT GUARD',
    title: 'Deny reads of trapped files',
    body: (
      <>
        <Mono c={C.dim}>PreToolUse → Read(README.md)</Mono>
        <Mono>
          <span style={{color: C.red, fontWeight: 700}}>DENIED</span> · hidden-tag-text, line 1
        </Mono>
        <Mono c={C.dim}>The agent never sees the content.</Mono>
      </>
    ),
  },
];

const W = 520;
const HGT = 210;

const EXTRAS = ['Canary mode', 'Verified scan receipts', 'Permission firewall', 'Baselines & diff mode', 'SARIF · JSON · HTML', 'pre-commit hook', '.agenttrap.toml policy'];

export const S7Defense: React.FC = () => {
  const frame = useCurrentFrame();
  const shieldT = interpolate(frame, [0, 60], [0, 1], clamp);
  const finale = ease(frame, 560, 30);

  return (
    <AbsoluteFill>
      <Environment tone={1} intensity={0.9} />
      <AbsoluteFill style={{opacity: 1 - finale * 0.85, filter: `blur(${finale * 6}px)`}}>
        <div style={{position: 'absolute', left: 0, right: 0, top: 70, textAlign: 'center'}}>
          <Kicker>THE DEFENSE · EVERY STAGE OF AN AI WORKFLOW</Kicker>
        </div>

        {/* Connectors with travelling pulses */}
        <svg width={1920} height={1080} style={{position: 'absolute', inset: 0}}>
          {NODES.map((n, i) => {
            const nx = n.x < CX ? n.x + W : n.x;
            const ny = n.y + HGT / 2;
            const t = ease(frame, n.at - 10, 30);
            const p = ((frame - n.at) / 50) % 1;
            const px = interpolate(p, [0, 1], [nx, CX]);
            const py = interpolate(p, [0, 1], [ny, CY]);
            return (
              <g key={i} opacity={t}>
                <line x1={nx} y1={ny} x2={CX} y2={CY} stroke={C.cyan} strokeOpacity={0.35} strokeWidth={2} strokeDasharray="6 8" />
                {frame > n.at ? <circle cx={px} cy={py} r={5} fill="#fff" style={{filter: `drop-shadow(0 0 8px ${C.cyan})`}} /> : null}
              </g>
            );
          })}
        </svg>

        {/* Central shielded repository */}
        <div style={{position: 'absolute', left: CX - 190, top: CY - 200, width: 380, height: 400, display: 'flex', alignItems: 'center', justifyContent: 'center'}}>
          <div style={{position: 'absolute'}}>
            <Shield size={380} t={shieldT} pulse={Math.sin(frame / 10) * 0.5 + 0.5} />
          </div>
          <div style={{textAlign: 'center', opacity: shieldT}}>
            <Logo size={150} glow={0.8} shine={(frame % 120) / 120} />
            <div style={{fontFamily: mono, fontSize: 18, color: C.cyanSoft, marginTop: 8, letterSpacing: '0.2em'}}>YOUR REPOSITORY</div>
          </div>
        </div>

        {NODES.map((n) => {
          const t = ease(frame, n.at, 24);
          const lit = interpolate(frame, [n.at, n.at + 20, n.at + 70], [0, 1, 0.35], clamp);
          return (
            <div
              key={n.tag}
              style={{
                position: 'absolute',
                left: n.x,
                top: n.y,
                width: W,
                height: HGT,
                padding: '22px 26px',
                borderRadius: 18,
                background: 'linear-gradient(180deg, rgba(10,24,44,0.92), rgba(5,12,26,0.94))',
                border: `1px solid ${C.cyan}${lit > 0.5 ? 'cc' : '44'}`,
                boxShadow: `0 30px 80px rgba(0,0,0,0.6), 0 0 ${20 + lit * 40}px ${C.cyan}${lit > 0.5 ? '66' : '22'}`,
                opacity: t,
                transform: `translateY(${(1 - t) * 30}px)`,
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{fontFamily: mono, fontSize: 15, letterSpacing: '0.3em', color: C.cyan}}>{n.tag}</div>
              <div style={{fontFamily: sans, fontWeight: 700, fontSize: 28, color: C.text, marginBottom: 6}}>{n.title}</div>
              {n.body}
            </div>
          );
        })}

        <div style={{position: 'absolute', left: 0, right: 0, top: 900, display: 'flex', justifyContent: 'center', gap: 12}}>
          {EXTRAS.map((e, i) => {
            const t = ease(frame, 400 + i * 10, 16);
            return (
              <span
                key={e}
                style={{
                  fontFamily: mono,
                  fontSize: 17,
                  padding: '8px 14px',
                  borderRadius: 8,
                  color: C.cyanSoft,
                  border: `1px solid ${C.cyan}44`,
                  background: `${C.cyan}0f`,
                  opacity: t,
                  transform: `translateY(${(1 - t) * 14}px)`,
                }}
              >
                {e}
              </span>
            );
          })}
        </div>
      </AbsoluteFill>

      <AbsoluteFill style={{justifyContent: 'center', alignItems: 'center', flexDirection: 'row', gap: 40}}>
        <CineText start={575} size={104} color={C.text}>
          SCAN.
        </CineText>
        <CineText start={600} size={104} color={C.cyanSoft} glow={C.cyan}>
          DETECT.
        </CineText>
        <CineText start={625} size={104} color="#ffffff" glow={C.cyan}>
          PROTECT.
        </CineText>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
