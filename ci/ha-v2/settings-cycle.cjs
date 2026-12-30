// One live cycle in the isolated habench LAN, fresh overlays per invocation.
// The client observes the kernel gateway identity. All router writes happen
// through visible controls. No command execution or SSH client on a router.
const { firefox } = require('playwright');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const net = require('node:net');
const { setTimeout: delay } = require('node:timers/promises');

const hosts = ['10.66.69.8', '10.66.69.9'];
const failure = process.argv.includes('--failed-self-test');
function sshClosed(host, port) {
    return new Promise((resolve, reject) => {
        const s = net.createConnection({ host, port });
        s.setTimeout(2500);
        s.on('timeout', () => { s.destroy(); resolve(); });
        s.on('error', e => e.code === 'ECONNREFUSED' ? resolve() : reject(e));
        s.on('connect', () => { s.destroy(); reject(new Error('SSH reachable on ' + host)); });
    });
}
// What a client has learned about its gateway: the address and the link-layer address (the two things that must not change).
// A probe that is not answered is not a change of identity: it is a gap (reported and bounded below), the learned entry stays what it was.
class Gap extends Error {}
function identity() {
    const ip = (...args) => JSON.parse(execFileSync('ip', ['-j', ...args], { encoding: 'utf8' }));
    const routers = ['-4', '-6'].map(f => {
        const route = ip(f, 'route', 'show', 'default')[0];
        assert.ok(route?.gateway, 'client lost its default route');
        // the entry of an idle client expires: one probe makes the kernel (re)learn the gateway's link-layer address, as any traffic of the client does
        try { execFileSync('ping', [f, '-c1', '-W1', route.gateway + (f === '-6' ? '%' + route.dev : '')], { stdio: 'ignore' }); }
        catch { throw new Gap('gateway does not answer'); }
        const neigh = ip(f, 'neigh', 'show', 'to', route.gateway, 'dev', route.dev)[0];
        if (!neigh?.lladdr) throw new Gap('gateway neighbour missing');
        return [route.gateway, neigh.lladdr];
    });
    assert.equal(routers[0][0], '10.66.69.1');
    assert.equal(routers[1][0], 'fe80::1');
    return JSON.stringify(routers);
}

async function signIn(page, host) {
    await page.goto('https://' + host + '/?ui=2');
    await page.locator('#u').fill('pxadmin');
    await page.locator('#p').fill(process.env.HA_LAB_PASSWORD);
    await page.locator('#go').click();
    await page.locator('#rail a').first().waitFor({ timeout: 15000 });
    await page.goto('https://' + host + '/system/ha');
    await page.getByTestId('ha-hero').waitFor({ timeout: 15000 });
}
async function login(browser, host) {
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    await signIn(page, host);
    return page;
}
async function read(page, path, again = true) {
    const r = await page.request.get(new URL('/api/ha' + path, page.url()).href).catch(() => null);
    if (r && r.status() === 401 && again) {
        // the router restarted its web service for the update: the sign-in is gone, as for any operator; sign in again
        const ok = await signIn(page, new URL(page.url()).host).then(() => true, () => false);   // still starting up: ask again on the next round
        return ok ? read(page, path, false) : null;
    }
    if (!r || r.status() >= 500 || r.status() === 404) return null;   // 404: the node has not published an update mark yet
    assert.ok(r.ok(), path + ' HTTP ' + r.status());
    return r.json();
}
async function waitState(name, readState, accept) {
    let last;
    for (;;) {
        const state = await readState();
        const detail = JSON.stringify(state);
        if (detail !== last) { console.error(new Date().toISOString().slice(11,19), name, detail); last = detail; }
        if (accept(state)) return state;
        await delay(1000);
    }
}
async function pair(a, b) {
    await b.locator('[data-a=offer]').click();
    await b.getByRole('button', {name:'Show code',exact:true}).click();
    const code = await b.getByTestId('ha-code').innerText({timeout:20000}).catch(async e => {
        throw new Error('no pairing code shown; the page says: ' + (await b.locator('body').innerText()).replace(/\s+/g,' ').slice(-600));
    });
    assert.match(code,/^\d{8}$/);
    await a.locator('[data-a=join]').click();
    await a.locator('#ha-code-input').fill(code);
    await a.getByTestId('drawer-ok').click();
    await waitState('pair',async () => {
        const s = await read(a, '/sync');
        const t = await read(b, '/sync');
        const error = await a.locator('.formerr.show').first().textContent({timeout:100}).catch(()=>null);
        if (error) throw new Error(error);
        return [s?.paired,t?.paired,s?.v2?.peer_selftest_state,t?.v2?.selftest_state,
            (await read(a,''))?.status.state,(await read(b,''))?.status.state];
    },s=>s.join() === 'true,true,ok,ok,MASTER,BACKUP');
}
async function cycle() {
    assert.equal(process.env.HA_SETTINGS_ISOLATED_LAB, 'yes');
    assert.ok(process.env.HA_LAB_PASSWORD && process.env.HA_FROM && process.env.HA_TO);
    assert.notEqual(process.env.HA_FROM,process.env.HA_TO);
    const blocked = () => Promise.all(hosts.flatMap(h => [22,2222].map(p=>sshClosed(h,p))));
    await blocked();
    const baseline = identity();
    let samples=0, changes=0, gaps=0, gapStart=0, maxGap=0;
    const monitor = setInterval(() => {
        samples++;
        try {
            const now = identity();
            if (gapStart) { maxGap = Math.max(maxGap, (Date.now() - gapStart) / 1000); gapStart = 0; }
            if (now !== baseline) { changes++; console.error('client-visible change', new Date().toISOString(), now); }
        } catch (e) {
            if (!(e instanceof Gap)) { changes++; console.error('client-visible change', new Date().toISOString(), String(e.message).slice(0, 120)); return; }
            gaps++; gapStart ||= Date.now();
            if (gaps === 1 || gaps % 20 === 0) console.error('gateway gap', new Date().toISOString(), gaps);
        }
    },250);
    const browser = await firefox.launch({ executablePath: process.env.FIREFOX_PATH });
    try {
        let [a,b] = await Promise.all(hosts.map(h=>login(browser,h)));
        await pair(a,b);
        await a.locator('[data-a=update]').click();
        const result = await waitState('update',async ()=>{
            const x = await read(a,'/update-mark'), y = await read(b,'/update-mark');
            const status = (await read(a,'/sync'))?.pair_status;
            const role = (await read(a,''))?.status.state;
            if (failure) {
                assert.equal(role,'MASTER');
                // the owner keeps serving: once it has a mark, that mark stays at the old version and never starts an update of its own
                if (x) { assert.equal(x.mark.version,process.env.HA_FROM); assert.notEqual(x.mark.state,'updating'); }
            }
            if (!failure && status?.startsWith('Update stopped')) throw new Error(status);
            return [x?.mark.version,x?.mark.state,y?.mark.version,y?.mark.state,role,status];
        },s=>failure ? s[3]==='rolled-back' && s[2]===process.env.HA_FROM && s[5]?.startsWith('Update stopped') :
            s[0]===process.env.HA_TO && s[2]===s[0] && s[1]==='updated' && s[3]==='updated' && s[4]==='BACKUP');
        await blocked();
        await a.reload();
        await a.locator('[data-a=disable]').click();
        await a.getByRole('button',{name:'Switch off failover',exact:true}).last().click();
        await waitState('off',async()=>Promise.all([a,b].map(async p=>{const x=await read(p,'/sync');return x?.paired===false && x?.api_key_set===false;})),s=>s.every(x=>x===true));
        await Promise.all([a.reload(),b.reload()]);
        await (failure ? pair(a,b) : pair(b,a));
        await blocked();
        if (gapStart) maxGap = Math.max(maxGap, (Date.now() - gapStart) / 1000);
        assert.equal(changes,0);
        assert.ok(maxGap < 120, 'the gateway did not answer for ' + maxGap + ' s');
        assert.ok(samples>0);
        console.log(JSON.stringify({failure, result, samples, client_visible_changes:changes,gap_samples:gaps,max_gap_s:maxGap,ssh_blocked:true}));
    } finally {
        clearInterval(monitor);
        await browser.close();
    }
}
cycle().catch(e=>{console.error(e);process.exitCode=1;});
