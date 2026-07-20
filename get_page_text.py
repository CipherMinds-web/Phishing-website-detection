import requests
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright
import re

def get_webpage_text(url):
    """Fetch webpage text with fallback and JS rendering."""
    print(f"[INFO] Launching browser for: {url}")
    text = ""

    #Try simple requests
    try:
        r = requests.get(url, timeout=10, headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == 200:
            soup = BeautifulSoup(r.text, 'html.parser')
            text = soup.get_text(separator=' ', strip=True)
            print(f"[INFO] Fast fetch length: {len(text)}")
    except Exception as e:
        print(f"[WARN] Fast fetch failed: {e}")

    #If very short, try JS-render
    if len(text) < 200:
        print("[INFO] Using Playwright (JS render)...")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page()
                page.goto(url, timeout=20000,wait_until="networkidle")
                html = page.content()
                browser.close()

            soup = BeautifulSoup(html, 'html.parser')
            text = soup.get_text(separator=' ', strip=True)
            print(f"[INFO] Rendered text length: {len(text)}")
        except Exception as e:
            print(f"[WARN] JS render failed: {e}")

    # Fallback for minimal text
    if len(text) < 100:
        print("[WARN] Very little text, using fallback...")
        domain = re.sub(r"https?://(www\.)?", "", url).split('/')[0]
        text = f"This website belongs to {domain}. It contains minimal visible text."

    #Final summary
    print(f"[INFO] Final text length: {len(text)}")
    print(f"[SNIPPET]\n{text[:300]}\n")
    return text