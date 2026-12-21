import React from 'react';
import {AbsoluteFill, interpolate, useCurrentFrame} from 'remotion';
import {CineText, Logo, Vignette, Wordmark} from '../components';
import {C, clamp, ease, mono} from '../theme';

export const S9Final: React.FC = () => {
  const frame = useCurrentFrame();
  const logo = ease(frame, 8, 50);
  const word = ease(frame, 40, 46);
  const url = ease(frame, 200, 30);
  const fadeOut = interpolate(frame, [318, 358], [1, 0], clamp);
  const flare = interpolate(frame, [8, 30, 90], [0, 1, 0.35], clamp);

  return (
    <AbsoluteFill style={{background: '#000', opacity: fadeOut}}>
      <AbsoluteFill
        style={{
          background: `radial-gradient(ellipse 40% 35% at 50% 36%, ${C.cyan}${Math.round(flare * 40)
            .toString(16)
            .padStart(2, '0')} 0%, transparent 70%)`,
        }}
      />
      {/* Horizontal lens streak */}
      <div
        style={{
          position: 'absolute',
          top: 330,
          left: 960 - 900 * flare,
          width: 1800 * flare,
          height: 2,
          background: `linear-gradient(90deg, transparent, ${C.cyan}, #fff, ${C.cyan}, transparent)`,
          opacity: flare * 0.7,
          filter: 'blur(1px)',
        }}
      />
      <AbsoluteFill style={{alignItems: 'center', paddingTop: 150, flexDirection: 'column'}}>
        <div style={{opacity: logo, transform: `scale(${0.85 + logo * 0.15})`}}>
          <Logo size={240} assemble={ease(frame, 14, 40)} shine={interpolate(frame, [40, 110], [0, 1], clamp)} glow={1.2} />
        </div>
        <div style={{marginTop: 34}}>
          <Wordmark size={120} t={word} />
        </div>
        <div style={{marginTop: 46, display: 'flex', flexDirection: 'column', gap: 22, alignItems: 'center'}}>
          <CineText start={100} size={44} weight={700} color={C.text}>
            YOUR AI DESERVES A SAFER CODEBASE.
          </CineText>
          <CineText start={145} size={26} weight={500} color={C.cyanSoft} style={{letterSpacing: '0.3em'}}>
            OPEN SOURCE · OFFLINE · ZERO DEPENDENCIES
          </CineText>
        </div>
        <div
          style={{
            marginTop: 54,
            display: 'flex',
            alignItems: 'center',
            gap: 16,
            padding: '16px 30px',
            borderRadius: 14,
            border: `1px solid ${C.cyan}66`,
            background: `${C.cyan}0f`,
            boxShadow: `0 0 40px ${C.cyan}33`,
            fontFamily: mono,
            fontSize: 32,
            color: C.text,
            opacity: url,
            transform: `translateY(${(1 - url) * 16}px)`,
          }}
        >
          <svg width={34} height={34} viewBox="0 0 16 16" fill={C.text}>
            <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
          </svg>
          github.com/PrinceXDev/agenttrap
        </div>
      </AbsoluteFill>
      <Vignette strength={0.9} />
    </AbsoluteFill>
  );
};
