const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {chromium} = require('playwright-core');

const jadeUrl = 'https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/';
const inspect = readFileSync(join(__dirname, 'inspect-tvb.js'), 'utf8');

async function main() {
  const browser = await chromium.launch({
    executablePath: process.env.TASK_CHROME,
    headless: false,
    chromiumSandbox: true
  });
  try {
    const page = await browser.newPage();
    const report = {version: browser.version()};
    try {
      const response = await page.goto(jadeUrl, {waitUntil: 'domcontentloaded', timeout: 20000});
      report.httpStatus = response?.status() ?? null;
    } catch (error) {
      report.navigationError = error.message.match(/net::ERR_[A-Z_]+/)?.[0] ?? error.name;
    }
    for (let attempt = 0; attempt < 30; attempt++) {
      await delay(900);
      try {
        report.evidence = await page.evaluate(inspect);
      } catch (error) {
        report.inspectError = error.name;
        continue;
      }
      if (report.evidence.playback || report.evidence.error || report.evidence.regionMessage) break;
    }
    console.log('CHROME_COMPARISON ' + JSON.stringify(report));
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error.name, error.message.split('\n')[0]);
  process.exitCode = 1;
});
