// Presentation regression test only. Run with Node and Playwright from the repo root.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { firefox } = require('playwright');

async function test() {
    const html = readFileSync('crates/patronus-web/templates/ha.html', 'utf8');
    const browser = await firefox.launch({ executablePath: process.env.FIREFOX_PATH });
    try {
        const page = await browser.newPage();
        await page.setContent(html.slice(html.indexOf('<div id="sync-v2"'), html.indexOf('</div>', html.indexOf('<div id="sync-v2"')) + 6));
        await page.addScriptTag({ content: html.slice(html.indexOf('const tm ='), html.indexOf('async function runSelfTest')) });
        const report = { generation: 3, version: '1.2', hash_match: true, ok: true, ts: Math.floor(Date.now()/1000) };
        const render = async (state, rep = report, accept = false) => {
            await page.evaluate(({ state, rep, accept }) => showV2({ v2: true, push: !accept, accept }, {
                source_generation: 4, peer_selftest_state: state, peer_selftest: rep,
                selftest_state: state, selftest: rep
            }), { state, rep, accept });
            return page.locator('#sync-v2-line').innerText();
        };
        assert.match(await render('unknown', null), /not reported/);
        assert.match(await render('behind'), /reported generation 3, owner generation 4/);
        assert.match(await render('pending', report, true), /Waiting/);
        assert.match(await render('red', { ...report, ok: false, checks: [
            { name: 'disk', detail: 'full', required: true, ok: false }
        ] }), /failed/);
        assert.equal(await page.locator('#sync-v2-checks').innerText(), 'disk: full');
        assert.match(await render('ok', { ...report, generation: 4 }), /generation 4 .*passed/);
        assert.equal(await page.locator('#sync-v2-checks li').count(), 0);
        const script = readFileSync('crates/patronus-web/ui2/js/sys-ha.js', 'utf8');
        await page.addScriptTag({ content: script.slice(script.indexOf('function standbyReport('), script.indexOf('function sync()')) });
        const modern = async (state, extra = {}) => page.evaluate(({ state, report, extra }) => {
            window.S = { settings: { v2: true }, v2: { peer_selftest: report, peer_selftest_state: state, ...extra } };
            window.esc = value => {
                const el = document.createElement('span');
                el.textContent = value;
                return el.innerHTML;
            };
            window.ago = String;
            document.body.innerHTML = standbyReport('push');
            return document.body.innerText;
        }, { state, report, extra });
        assert.match(await modern('ok'), /passed/);
        assert.match(await modern('pending'), /Waiting/);
        assert.match(await modern('behind', { source_generation: 5 }), /owner generation 5/);
        assert.match(await modern('ok', { paused: { since: 5, reason: 'schema' } }), /paused .*schema/);
        assert.match(await modern('red', { peer_selftest: { ...report, ok: false,
            checks: [{ name: 'disk', ok: false, required: true, detail: '<b>full</b>' }]
        } }), /failed.*disk: <b>full<\/b>/);
        assert.equal(await page.locator('b').count(), 0);
    } finally {
        await browser.close();
    }
}
test().catch(error => { console.error(error); process.exitCode = 1; });
