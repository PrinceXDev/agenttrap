// Renders preview stills from one bundle: node scripts/stills.mjs 60 300 ...
import {bundle} from '@remotion/bundler';
import {renderStill, selectComposition} from '@remotion/renderer';
import path from 'node:path';

const frames = process.argv.slice(2).map(Number);
const serveUrl = await bundle({entryPoint: path.resolve('src/index.ts')});
const composition = await selectComposition({serveUrl, id: 'AgentTrapLaunch'});
for (const frame of frames) {
  await renderStill({composition, serveUrl, frame, output: `out/stills/f${String(frame).padStart(4, '0')}.png`, scale: 0.5});
  console.log('ok', frame);
}
