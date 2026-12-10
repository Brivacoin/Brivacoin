"""Smoke-test the packaged Wails app on a disposable GitHub-hosted Windows runner."""
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import psutil
from playwright.sync_api import sync_playwright


def debug_endpoint(app, profile, port):
    # Only attach if the listener is loopback-only and the owner is the private WebView.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if app.poll() is not None:
            raise RuntimeError(f"Packaged Brivacoin exited with code {app.returncode}")
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            connection.request("GET", "/json/version")
            response = connection.getresponse()
            if response.status == 200:
                endpoint = json.loads(response.read(8192)).get("webSocketDebuggerUrl", "")
                listeners = [entry for entry in psutil.net_connections(kind="tcp")
                             if entry.status == psutil.CONN_LISTEN and entry.laddr.port == port]
                local = all(entry.laddr.ip in ("127.0.0.1", "::1") for entry in listeners)
                children = {child.pid for child in psutil.Process(app.pid).children(recursive=True)}
                def owned(entry):
                    process = psutil.Process(entry.pid)
                    return process.name().casefold() == "msedgewebview2.exe" and (
                        process.pid in children or any(str(profile).casefold() in arg.casefold() for arg in process.cmdline()))
                path = re.fullmatch(rf"ws://(?:127\.0\.0\.1|localhost):{port}(/devtools/browser/[\w-]+)", endpoint)
                if listeners and local and all(owned(entry) for entry in listeners) and path:
                    return f"ws://127.0.0.1:{port}{path.group(1)}"
        except (OSError, http.client.HTTPException, ValueError, psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        finally:
            connection.close()
        time.sleep(0.25)
    return None


def check_accessibility(app):
    # WebView2 can expose accessibility controls even when its CDP transport is unavailable.
    from pywinauto import Desktop
    window = Desktop(backend="uia").window(title="Brivacoin Vault", process=app.pid)
    window.wait("visible", timeout=30)
    def button(title):
        control = window.child_window(title=title, control_type="Button")
        control.wait("visible enabled", timeout=30)
        return control.wrapper_object()
    button("Reveal recovery phrase")
    # Read only the labelled public address. Never enumerate text/value from the wallet form.
    address = window.child_window(title="Your public IBR wallet address", control_type="Edit")
    address.wait("visible", timeout=30)
    if not re.fullmatch(r"ibr1[a-z2-7]{40}", address.wrapper_object().get_value()):
        raise RuntimeError("The wallet did not generate its public address")
    if window.child_window(title="Your private recovery phrase", control_type="List").exists(timeout=0.5):
        raise RuntimeError("Recovery words were exposed in the accessibility tree")
    start = window.child_window(title="Start my node", control_type="Button")
    if not start.exists() or start.is_enabled():
        raise RuntimeError("Fresh wallet startup bypassed backup confirmation")


def check_startup(app, profile, port):
    endpoint = debug_endpoint(app, profile, port)
    if not endpoint:
        children = psutil.Process(app.pid).children(recursive=True)
        has_webview = any(child.name().casefold() == "msedgewebview2.exe" for child in children if child.is_running())
        print(f"No app-owned CDP listener; checking the Windows accessibility tree (WebView2 child found: {has_webview}).", flush=True)
        check_accessibility(app)
        return
    with sync_playwright() as playwright:
        browser = playwright.chromium.connect_over_cdp(endpoint, timeout=30000)
        if len(browser.contexts) != 1:
            raise RuntimeError("Expected one fresh WebView2 context")
        context = browser.contexts[0]
        page = context.pages[0] if context.pages else context.wait_for_event("page", timeout=30000)
        page.set_default_timeout(30000)
        if page.locator("#preview-banner").is_visible():
            raise RuntimeError("The packaged UI fell back to a static preview")
        page.locator("#setup-screen").wait_for()
        page.wait_for_function("""() => {
            const address = document.querySelector('#setup-public-address');
            const reveal = document.querySelector('#toggle-mnemonic');
            return address && /^ibr1[a-z2-7]{40}$/.test(address.value) && reveal && !reveal.disabled;
        }""")
        # Check structural state only. Keep wallet words out of test output and traces.
        concealed = page.evaluate("""() =>
            document.querySelector('#mnemonic-grid').hidden &&
            document.querySelector('#mnemonic-grid').getClientRects().length === 0 &&
            document.querySelector('#mnemonic-grid').children.length === 12 &&
            document.querySelector('#toggle-mnemonic').getAttribute('aria-expanded') === 'false' &&
            !document.querySelector('#recovery-confirm').checked
        """)
        if not concealed or page.locator("#start-node-button").is_enabled():
            raise RuntimeError("The generated wallet preview did not protect the recovery phrase")


def stop_process_tree(app, profile):
    # Include orphaned WebView2 subprocesses only if they use this test's unique profile.
    owned = set()
    try:
        if app.poll() is None:
            parent = psutil.Process(app.pid)
            owned.update(parent.children(recursive=True))
            owned.add(parent)
    except psutil.NoSuchProcess:
        pass
    expected = str(profile).casefold()
    for proc in psutil.process_iter(["name"]):
        if (proc.info["name"] or "").casefold() != "msedgewebview2.exe":
            continue
        try:
            if any(expected in arg.casefold() for arg in proc.cmdline()):
                owned.update(proc.children(recursive=True))
                owned.add(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    for proc in owned:
        try:
            proc.kill()
        except psutil.NoSuchProcess:
            pass
    _, remaining = psutil.wait_procs(owned, timeout=15)
    app.wait(timeout=15)
    if remaining:
        raise RuntimeError("A test-owned subprocess did not exit")


def main():
    if os.name != "nt" or os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("This native smoke test runs only on GitHub-hosted Windows runners")
    binary = Path(sys.argv[1]).resolve(strict=True)
    if binary.name.casefold() != "brivacoin.exe":
        raise SystemExit("Pass the packaged Brivacoin.exe")
    with tempfile.TemporaryDirectory(prefix="brivacoin-ui-", dir=os.environ["RUNNER_TEMP"]) as temp:
        root = Path(temp)
        package = root / "package"
        shutil.copytree(binary.parent, package)
        profile = root / "webview"
        env = os.environ.copy()
        # Keep the normal Windows runtime search path. Isolate the app's documented
        # data root and the dedicated WebView2 profile instead of shadowing LOCALAPPDATA.
        data = root / "appdata"
        data.mkdir()
        env["IBR_DATA_DIR"] = str(data)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        env["WEBVIEW2_USER_DATA_FOLDER"] = str(profile)
        env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = f"--remote-debugging-address=127.0.0.1 --remote-debugging-port={port} --force-renderer-accessibility"
        app = subprocess.Popen([str(package / binary.name)], cwd=package, env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check_startup(app, profile, port)
        finally:
            stop_process_tree(app, profile)
    print("PASS: Vault opened the wallet screen with a concealed recovery phrase.")


if __name__ == "__main__":
    main()
