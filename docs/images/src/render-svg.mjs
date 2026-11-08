// Rasterise hand-authored SVG diagrams to PNG at 2x using the Chromium that
// mermaid-cli already downloads. Run from this directory:
//
//   npx -y @mermaid-js/mermaid-cli --version          # ensures puppeteer + Chromium are cached
//   PUP=$(ls -d ~/.npm/_npx/*/node_modules/puppeteer | head -1)/lib/puppeteer/puppeteer.js \
//     node render-svg.mjs system-context.svg logical-architecture.svg escalation-binding-lifecycle.svg
//
// Output goes to ../<name>.png. The Mermaid source (*.mmd) is rendered separately; see its header.
import { readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const puppeteer = (await import(process.env.PUP)).default;
const files = process.argv.slice(2);
const browser = await puppeteer.launch({ headless: true });
const page = await browser.newPage();
for (const f of files) {
  const svg = readFileSync(f, 'utf8');
  const [, w, h] = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
  await page.setViewport({ width: +w, height: +h, deviceScaleFactor: 2 });
  await page.goto(pathToFileURL(f).href, { waitUntil: 'load' });
  const out = join('..', basename(f).replace(/\.svg$/, '.png'));
  await page.screenshot({ path: out, clip: { x: 0, y: 0, width: +w, height: +h } });
  console.log('rendered', f, '->', out);
}
await browser.close();
