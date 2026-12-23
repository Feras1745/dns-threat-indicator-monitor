"""Start the app, sign in, load the sample files and check the findings.

Used by the "Windows and macOS check" workflow. It needs: pip install playwright
"""
import csv
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request  # only to wait for the app on localhost; no domain is contacted
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parents[1]
URL = "http://localhost:8599"
SCREENSHOT = REPO / "smoke.png"


def wait_for_app():
    for _ in range(120):
        try:
            urllib.request.urlopen(URL)
            return
        except OSError:
            time.sleep(0.5)
    raise SystemExit("The app did not start.")


def check_app():
    password = secrets.token_urlsafe(12)
    with sync_playwright() as play:
        browser = play.chromium.launch()
        page = browser.new_page(viewport={"width": 1400, "height": 1000}, accept_downloads=True)
        page.goto(URL)
        page.get_by_role("textbox", name="Username", exact=True).fill("manager")
        page.get_by_role("textbox", name="Password", exact=True).fill(password)
        page.get_by_role("button", name="Create account", exact=True).click()
        page.get_by_text("Upload a DNS log and a list of bad domains to start.").wait_for()

        for position, name in enumerate(["dns_log_sample.csv", "indicators.csv"]):
            page.locator("input[type=file]").nth(position).set_input_files(REPO / "data" / name)
            page.wait_for_timeout(2000)

        button = page.get_by_role("button", name="Download warnings (CSV)")
        button.wait_for()
        with page.expect_download() as download:
            button.click()
        with open(download.value.path(), encoding="utf-8-sig", newline="") as handle:
            found = [(row["method"], row["domain"]) for row in csv.DictReader(handle)]

        page.wait_for_timeout(1500)
        errors = page.locator("[data-testid=stException]").count()
        page.screenshot(path=SCREENSHOT)
        browser.close()

    expected = [("exact", "bad.test"), ("suffix", "a.bad.test"), ("frequency", "repeat.example"), ("beaconing", "repeat.example"), ("beaconing", "slow.example")]
    if found != expected or errors:
        raise SystemExit(f"Wrong result. Findings: {found}. Errors on the page: {errors}.")
    print("App check passed:", found)


def main():
    # Work in a copy so that no database is left in the project folder.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        copy = Path(folder) / "app"
        shutil.copytree(REPO, copy, ignore=shutil.ignore_patterns(".git", ".venv", "reviews.db"))
        server = subprocess.Popen(
            [sys.executable, "-m", "streamlit", "run", "app.py", "--server.headless", "true",
             "--server.port", "8599", "--browser.gatherUsageStats", "false"],
            cwd=copy,
        )
        try:
            wait_for_app()
            check_app()
        finally:
            server.terminate()
            server.wait()


if __name__ == "__main__":
    main()
