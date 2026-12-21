import React from 'react';
import {AbsoluteFill, Audio, Sequence, staticFile} from 'remotion';
import {Captions, Cue, SceneFade} from './components';
import {S1Threat} from './scenes/S1Threat';
import {S2Problem} from './scenes/S2Problem';
import {S3Attack} from './scenes/S3Attack';
import {S4Meet} from './scenes/S4Meet';
import {S5How} from './scenes/S5How';
import {S6Demo} from './scenes/S6Demo';
import {S7Defense} from './scenes/S7Defense';
import {S8Trust} from './scenes/S8Trust';
import {S9Final} from './scenes/S9Final';
import {SCENES, sceneStart} from './theme';

const VIEWS: Record<(typeof SCENES)[number]['id'], React.FC> = {
  threat: S1Threat,
  problem: S2Problem,
  attack: S3Attack,
  meet: S4Meet,
  how: S5How,
  demo: S6Demo,
  defense: S7Defense,
  trust: S8Trust,
  final: S9Final,
};

/**
 * Set to true after adding public/voiceover.mp3 (read from NARRATION.md).
 * Captions stay on either way so the video works muted.
 */
const HAS_VOICEOVER = false;

const at = (id: Parameters<typeof sceneStart>[0], from: number, to: number, text: string): Cue => ({
  from: sceneStart(id) + from,
  to: sceneStart(id) + to,
  text,
});

// Narration, timed to each scene's visuals. Kept in sync with NARRATION.md.
export const CUES: Cue[] = [
  at('threat', 125, 225, 'Every day, developers point AI coding agents at code they did not write.'),
  at('threat', 230, 335, 'But some repositories carry instructions that only the AI can see.'),
  at('problem', 20, 140, 'You read what GitHub renders. Your agent reads every single byte.'),
  at('problem', 150, 370, 'Invisible Unicode. Hidden comments. Look-alike letters. Config files that run on their own.'),
  at('problem', 380, 520, 'Linters and secret scanners were never built to look for these.'),
  at('attack', 15, 140, 'You ask your agent for a simple summary.'),
  at('attack', 145, 340, 'It reads the repo and finds an instruction you never wrote.'),
  at('meet', 10, 165, 'AgentTrap stops the agent before it reads a single file, and scans the repository first.'),
  at('meet', 175, 330, 'An open-source security layer between untrusted code and your AI agent.'),
  at('how', 15, 235, 'First, it decodes hidden characters, look-alike letters and encoded payloads.'),
  at('how', 250, 470, 'Next it detects intent, with twenty-seven rules across six categories of attack.'),
  at('how', 490, 710, 'Then it scores by context: the same line is low risk in a README, high risk when hidden.'),
  at('demo', 20, 200, 'One command. Nothing to install. No dependencies.'),
  at('demo', 215, 450, 'Every finding comes with the file, the line, the severity, and the hidden text revealed.'),
  at('demo', 470, 600, 'Then a clear trust verdict for the whole repository.'),
  at('demo', 640, 880, 'Here the answer is no: sixteen high findings, and a risk score of one hundred.'),
  at('defense', 20, 200, 'AgentTrap fits wherever AI touches your code.'),
  at('defense', 205, 390, 'Scan unfamiliar repositories. Block dangerous pull requests in GitHub Actions.'),
  at('defense', 395, 560, 'Let agents request scans over MCP, and let Agent Guard deny reads of trapped files.'),
  at('trust', 20, 250, 'It runs offline, uses only the Python standard library, and never executes what it scans.'),
  at('trust', 260, 520, 'Every claim is backed by tests: zero false-positive highs on 2,809 trusted files.'),
];

export const AgentTrapLaunch: React.FC = () => {
  let t = 0;
  return (
    <AbsoluteFill style={{background: '#000'}}>
      {SCENES.map((s) => {
        const View = VIEWS[s.id];
        const from = t;
        t += s.dur;
        return (
          <Sequence key={s.id} from={from} durationInFrames={s.dur} name={s.id}>
            <SceneFade dur={s.dur} inLen={s.id === 'threat' ? 1 : 14}>
              <View />
            </SceneFade>
          </Sequence>
        );
      })}
      <Captions cues={CUES} />
      <Audio src={staticFile('soundtrack.wav')} volume={HAS_VOICEOVER ? 0.55 : 0.9} />
      {HAS_VOICEOVER ? <Audio src={staticFile('voiceover.mp3')} /> : null}
    </AbsoluteFill>
  );
};
