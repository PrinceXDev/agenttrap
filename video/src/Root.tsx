import {Composition} from 'remotion';
import {AgentTrapLaunch} from './Video';
import {FPS, TOTAL_FRAMES} from './theme';

export const RemotionRoot: React.FC = () => (
  <Composition
    id="AgentTrapLaunch"
    component={AgentTrapLaunch}
    durationInFrames={TOTAL_FRAMES}
    fps={FPS}
    width={1920}
    height={1080}
  />
);
