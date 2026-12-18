"""Retake the screenshots in docs/screenshots/ and the page's social card from the console's demo mode.

    python3 tools/screenshots.py            # needs Chrome, Chromium or Edge; nothing else

Starts the demo (made-up data) on a free loopback port, has a headless browser photograph each page, and stops the
demo. BROWSER=/path/to/chrome picks the browser.
"""
import os, shutil, socket, subprocess, sys, tempfile, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "screenshots")
PAGES = [("overview", "#/overview", 1500, 960), ("alerts", "#/alerts?sev=0", 1500, 600),
         ("device", "#/device/02%3A00%3A00%3A00%3A01%3A20", 1500, 900), ("evidence", "#/evidence", 1500, 560),
         ("findings", "#/findings", 1500, 970), ("help", "#/help", 1500, 2030), ("settings", "#/settings", 1500, 1000),
         ("status", "#/status", 1500, 2300),
         ("health", "#/device/02%3A00%3A00%3A00%3A01%3A31?tab=Connection%20health", 1500, 1500)]
CANDIDATES = [os.environ.get("BROWSER", ""),
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              "google-chrome", "chromium", "chromium-browser", "microsoft-edge"]


def browser():
    for c in CANDIDATES:
        if c and (os.path.exists(c) or shutil.which(c)):
            return shutil.which(c) or c
    sys.exit("No Chrome, Chromium or Edge found: set BROWSER=/path/to/it")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def shoot(exe, url, path, width, height, profile):
    subprocess.run([exe, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                    f"--user-data-dir={profile}", "--force-device-scale-factor=1", f"--window-size={width},{height}",
                    "--virtual-time-budget=9000", f"--screenshot={path}", url],
                   capture_output=True, timeout=120)
    if not os.path.exists(path):
        sys.exit(f"The browser made no picture for {url}")
    print("saved", os.path.relpath(path, ROOT))


def main():
    exe = browser()
    os.makedirs(OUT, exist_ok=True)
    port = free_port()
    data = tempfile.mkdtemp(prefix="ids-pi-shots-")
    demo = subprocess.Popen([sys.executable, os.path.join(ROOT, "console", "app.py"), "demo", str(port), data],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(120):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/me", timeout=2)
                break
            except OSError:
                time.sleep(0.5)
        else:
            sys.exit("The demo didn't start")
        profile = tempfile.mkdtemp(prefix="ids-pi-browser-")
        for name, route, w, h in PAGES:
            shoot(exe, f"http://127.0.0.1:{port}/{route}", os.path.join(OUT, name + ".png"), w, h, profile)
        card = os.path.join(ROOT, "tools", "social-card.html")
        shutil.copy(os.path.join(OUT, "overview.png"), os.path.join(ROOT, "tools", "_overview.png"))
        try:
            shoot(exe, "file:///" + card.replace("\\", "/"), os.path.join(ROOT, "site", "images", "social-preview.png"),
                  1280, 640, profile)
        finally:
            os.remove(os.path.join(ROOT, "tools", "_overview.png"))
        shutil.rmtree(profile, ignore_errors=True)
    finally:
        demo.terminate()
        demo.wait(timeout=20)
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
