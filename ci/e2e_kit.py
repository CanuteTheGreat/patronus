"""Shared helpers of the browser (Playwright) lane scripts, ci/*-e2e.py and ci/a11y/axe_gate.py.

Why this exists (2026-12-27, runs 63460 and 64018): the lane scripts clicked and asserted the moment the page's HTML had
arrived. The page's own scripts then still had work in flight (the data of the page, the save of the last click, the
reload after an add), so on a busy build host a click landed before its handler had its data, or on a state that the
late answer of an earlier request overwrote afterwards. Fixed `wait_for_timeout(1500)` calls only moved the odds.

The rule these helpers implement: never wait for a TIME, wait for the CONDITION, and know what the page is doing.
  * every page made by `new_context` counts its in-flight fetch / XMLHttpRequest calls (and remembers when the last one
    ended) in `window.__e2e`;
  * `settle(page)` returns when the document is complete, nothing is in flight and nothing ended in the last
    `quiet_ms` (measured inside the page, so a chain of requests that each start from the previous answer is waited
    out), and when it cannot it says WHICH requests are still open;
  * `goto`, `reload`, `click`, `login` end with a settle; `run_main` prints what the page was waiting for (open requests,
    URL, visible text) and saves a screenshot when a script dies, so a red lane names its cause.
A request that never ends by design (a live stream, a long poll) is named in `ignore` (a regular expression on the URL).

Import it from the script's own directory (ci/netlab/run.sh copies it next to the scenarios, a11y/run-e2e.sh runs in ci/).
"""
import json
import os
import re
import sys
import time
import traceback

# one answer of the page may take this long on a loaded box before the script gives up on it (Playwright's own default)
STEP_TIMEOUT_MS = int(os.environ.get("E2E_STEP_TIMEOUT_MS", "30000"))
QUIET_MS = int(os.environ.get("E2E_QUIET_MS", "300"))

INIT_JS = r"""
(() => {
  if (window.__e2e) return;
  const s = window.__e2e = { open: new Map(), seq: 0, last: performance.now(), done: 0, ignore: null };
  const watched = (u) => !(s.ignore && new RegExp(s.ignore).test(u));
  const begin = (u) => { const id = ++s.seq; s.open.set(id, { url: String(u), t: performance.now() }); return id; };
  const end = (id) => { s.open.delete(id); s.last = performance.now(); s.done++; };
  const of = window.fetch;
  if (of) {
    window.fetch = function (input, init) {
      const u = (input && input.url) || input;
      const id = begin(((init && init.method) || (input && input.method) || 'GET') + ' ' + u);
      let p;
      try { p = of.apply(this, arguments); } catch (e) { end(id); throw e; }
      return p.then((r) => { end(id); return r; }, (e) => { end(id); throw e; });
    };
  }
  const xo = XMLHttpRequest.prototype.open, xs = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (m, u) { this.__e2e_u = m + ' ' + u; return xo.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function () {
    const id = begin(this.__e2e_u || 'XHR');
    this.addEventListener('loadend', () => end(id));
    return xs.apply(this, arguments);
  };
  s.pending = () => [...s.open.values()].filter((r) => watched(r.url));
})();
"""

failures = []
_pages = []


def check(name, ok, detail: object = ""):
    """PASS/FAIL line in the format every lane greps; a FAIL is collected for the final verdict."""
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:600]), flush=True)
    if not ok:
        failures.append(name)


def finish(ok_line):
    """Print the verdict and exit (0 = every check passed)."""
    print(("FAILED: " + ", ".join(failures)) if failures else ok_line, flush=True)
    sys.exit(1 if failures else 0)


_TIMED = ("click", "fill", "goto", "reload", "wait_for_selector", "wait_for_function", "wait_for_url", "select_option",
          "focus", "press", "check", "set_checked", "hover", "dblclick", "wait_for_load_state")


def _watch_page(page):
    """Remember the page, and make a timeout of any of its calls print what the page was doing AT THAT MOMENT (after
    the exception has left the script's `with sync_playwright()` the browser is gone and nothing can be read)."""
    _pages.append(page)
    for name in _TIMED:
        orig = getattr(page, name, None)
        if orig is None:
            continue

        def wrapped(*a, __orig=orig, __name=name, **kw):
            try:
                return __orig(*a, **kw)
            except Exception as e:
                if "Timeout" in type(e).__name__ or "Timeout" in str(e)[:80]:
                    print("DIAG at timeout of page.%s(%s): %s" % (__name, ", ".join(repr(x)[:60] for x in a[:1]), str(e).splitlines()[0][:160]), flush=True)
                    diagnose(page, "timeout-" + __name)
                raise
        setattr(page, name, wrapped)


# what pages of the product ask for on their own clock: base.html's pending-change banner (every 5 s, every page) and the
# dashboard's live widget, activity widget and refresh of its numbers (dashboard.html, widgets/live.html)
BASE_POLLERS = r"^GET /api/system/generations/pending$|^GET /$|/api/v1/system/activity|/api/v1/dashboard/live"


def new_context(browser, ignore=None, **kw):
    """A browser context whose pages count their in-flight requests. `ignore`: regexp of further requests that a page
    makes on its own clock or that never end (they are not what a script waits for)."""
    kw.setdefault("ignore_https_errors", True)
    ctx = browser.new_context(**kw)
    ctx.set_default_timeout(STEP_TIMEOUT_MS)
    ctx.on("page", _watch_page)
    pat = BASE_POLLERS + ("|" + ignore if ignore else "")
    ctx.add_init_script(INIT_JS + "\nwindow.__e2e.ignore = %s;" % json.dumps(pat))
    return ctx


def open_requests(page):
    """The requests the page has started and not seen end (what it is waiting for), for messages."""
    try:
        return page.evaluate(
            "() => window.__e2e ? window.__e2e.pending().map(r => r.url + ' (' + Math.round(performance.now() - r.t) + ' ms)') : ['(not instrumented)']")
    except Exception as e:  # the page is navigating
        return ["(page not readable: %s)" % str(e)[:80]]


def settle(page, quiet_ms=None, timeout=None, what="the page"):
    """Wait until the document is complete, none of its requests is open and none ended `quiet_ms` ago or less."""
    quiet = QUIET_MS if quiet_ms is None else quiet_ms
    limit = STEP_TIMEOUT_MS if timeout is None else timeout
    page.wait_for_load_state("load", timeout=limit)
    try:
        page.wait_for_function(
            """(q) => { const s = window.__e2e; if (!s) return document.readyState === 'complete';
                        return document.readyState === 'complete' && s.pending().length === 0 && performance.now() - s.last >= q; }""",
            arg=quiet, timeout=limit, polling="raf")
    except Exception as e:
        raise AssertionError("%s did not settle in %d ms; still waiting for: %s" % (what, limit, open_requests(page))) from e


def goto(page, url, **kw):
    page.goto(url, **kw)
    settle(page)


def reload(page):
    page.reload()
    settle(page)


def click(page, selector, settle_after=True, **kw):
    """Click, and wait for what the click set going (saves, reloads of the page that follow)."""
    page.click(selector, **kw)
    if settle_after:
        settle(page, what="after clicking " + selector)


def submit_and_answer(page, selector, url_part, method="PUT", timeout=None):
    """Click a submit control and return the response of the request it makes: waits for THE ANSWER, not for a time."""
    with page.expect_response(lambda r: url_part in r.url and r.request.method == method,
                              timeout=STEP_TIMEOUT_MS if timeout is None else timeout) as info:
        page.click(selector)
    return info.value


def wait_until(fn, what, timeout_s=30.0, every_s=0.25, page=None):
    """Poll `fn()` until it is truthy. Pass `page` when `fn` reads something the page's events fill in (dialogs, console):
    Playwright's sync API delivers events only while it is called, so the pause is `page.wait_for_timeout`."""
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout_s:
        last = fn()
        if last:
            return last
        if page is not None:
            page.wait_for_timeout(int(every_s * 1000))
        else:
            time.sleep(every_s)
        every_s = min(every_s * 1.5, 2.0)
    raise AssertionError("timed out after %.0f s waiting for %s (last value %r)" % (timeout_s, what, last))


def api(page, path, method="GET", body=None):
    r = page.evaluate(
        """async ([p, m, b]) => { const r = await fetch(p, {method: m, credentials: 'same-origin',
             headers: b ? {'content-type': 'application/json'} : {}, body: b ? JSON.stringify(b) : undefined});
             return {status: r.status, body: await r.text()}; }""",
        [path, method, body],
    )
    try:
        r["json"] = json.loads(r["body"])
    except ValueError:
        r["json"] = None
    return r


def login(page, base, user, password):
    """Sign in and wait until the page after the login has drawn its data."""
    goto(page, base + "/login")
    page.fill("#username", user)
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_url(lambda u: "/login" not in u, timeout=STEP_TIMEOUT_MS)
    settle(page, what="the page after login")


def diagnose(page, tag="e2e"):
    """What was the page doing when the script gave up: URL, open requests, visible text, a screenshot."""
    try:
        print("DIAG %s: url=%s" % (tag, page.url), flush=True)
        print("DIAG %s: open requests: %s" % (tag, open_requests(page)), flush=True)
        txt = page.evaluate("() => (document.body ? document.body.innerText : '').replace(/\\s+/g, ' ').slice(0, 400)")
        print("DIAG %s: page text: %s" % (tag, txt), flush=True)
        shots = os.environ.get("E2E_SHOT_DIR", "")
        if shots:
            os.makedirs(shots, exist_ok=True)
            page.screenshot(path=os.path.join(shots, "fail-%s.png" % re.sub(r"[^A-Za-z0-9_.-]", "_", tag)))
    except Exception as e:
        print("DIAG %s: page not readable (%s)" % (tag, str(e)[:100]), flush=True)


def run_main(main, pages=None):
    """Run `main()`; when it raises, print the traceback, then DIAG for every page still open, and exit 1."""
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        traceback.print_exc()
        for i, p in enumerate(pages() if pages else [q for q in _pages if not q.is_closed()]):
            diagnose(p, "page%d" % i)
        sys.exit(1)
