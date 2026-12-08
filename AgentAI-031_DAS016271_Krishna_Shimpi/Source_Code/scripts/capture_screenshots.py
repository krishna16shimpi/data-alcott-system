"""Capture live rendered screenshots of all 10 Streamlit tabs via Chrome DevTools Protocol."""

from __future__ import annotations

import asyncio
import base64
import json
import subprocess
import sys
import time
from pathlib import Path
import requests
import websockets

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.config import SCREENSHOTS_DIR

CHROME_PATHS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
]

TAB_FILES = [
    ("Dashboard", "01_dashboard.png"),
    ("Event Stream", "02_event_stream.png"),
    ("Alerts", "03_alerts.png"),
    ("Incidents", "04_incidents.png"),
    ("Threat Intel", "05_threat_intel.png"),
    ("Vulnerabilities", "06_vulnerabilities.png"),
    ("Phishing", "07_phishing.png"),
    ("Compliance", "08_compliance.png"),
    ("Reports", "09_reports.png"),
    ("Admin", "10_admin.png"),
]


def _find_browser() -> str:
    for p in CHROME_PATHS:
        if Path(p).exists():
            return p
    raise FileNotFoundError("Chrome or Edge not found.")


async def _capture_all(ws_url: str) -> None:
    async with websockets.connect(ws_url, max_size=25 * 1024 * 1024) as ws:
        msg_id = 0

        async def cdp(method: str, params: dict | None = None) -> dict:
            nonlocal msg_id
            msg_id += 1
            await ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
            while True:
                raw = await ws.recv()
                data = json.loads(raw)
                if data.get("id") == msg_id:
                    return data

        await cdp("Page.enable")
        await cdp("Runtime.enable")
        await cdp("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 950, "deviceScaleFactor": 1, "mobile": False
        })
        await cdp("Page.navigate", {"url": "http://localhost:8505"})

        # Wait until Streamlit tabs render
        for _ in range(35):
            await asyncio.sleep(1.0)
            res = await cdp("Runtime.evaluate", {
                "expression": "document.querySelectorAll('[role=\"tab\"], [data-baseweb=\"tab\"]').length",
                "returnByValue": True,
            })
            cnt = res.get("result", {}).get("result", {}).get("value", 0)
            if cnt and int(cnt) >= 10:
                break

        await asyncio.sleep(3.5)

        for tab_idx, (tab_label, fname) in enumerate(TAB_FILES):
            js_rect = f"""
            (() => {{
                const tabs = Array.from(document.querySelectorAll('[role="tab"], [data-baseweb="tab"]'));
                const target = tabs[{tab_idx}] || tabs.find(t => t.textContent.trim().includes({json.dumps(tab_label)}));
                if (!target) return null;
                target.scrollIntoView({{block: 'center', inline: 'center'}});
                target.click();
                const r = target.getBoundingClientRect();
                return {{x: r.left + r.width / 2, y: r.top + r.height / 2, text: target.textContent.trim()}};
            }})()
            """
            rect_res = await cdp("Runtime.evaluate", {"expression": js_rect, "returnByValue": True})
            rect = rect_res.get("result", {}).get("result", {}).get("value")
            if isinstance(rect, dict):
                await cdp("Input.dispatchMouseEvent", {"type": "mousePressed", "x": rect["x"], "y": rect["y"], "button": "left", "clickCount": 1})
                await cdp("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": rect["x"], "y": rect["y"], "button": "left", "clickCount": 1})
            await asyncio.sleep(2.5)
            # Scroll main pane to top so header and charts are visible
            await cdp("Runtime.evaluate", {
                "expression": "window.scrollTo(0, 0); document.querySelectorAll('[data-testid=\"stMain\"], section.main').forEach(el => el.scrollTop = 0);"
            })
            await asyncio.sleep(0.5)
            shot = await cdp("Page.captureScreenshot", {"format": "png", "fromSurface": True})
            b64 = shot.get("result", {}).get("data", "")
            if b64:
                out_path = SCREENSHOTS_DIR / fname
                out_path.write_bytes(base64.b64decode(b64))
                print(f"Captured [{tab_idx}] {tab_label} (rect={rect}) -> {out_path}")


def main() -> None:
    browser_exe = _find_browser()
    py_exe = str(BASE_DIR / ".venv" / "Scripts" / "python.exe")

    st_proc = subprocess.Popen(
        [py_exe, "-m", "streamlit", "run", "app.py", "--server.port", "8505", "--server.headless", "true"],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    user_data_dir = BASE_DIR / "output" / "_chrome_profile"
    user_data_dir.mkdir(parents=True, exist_ok=True)
    br_proc = subprocess.Popen(
        [
            browser_exe,
            "--headless=new",
            "--disable-gpu",
            "--remote-debugging-port=9229",
            f"--user-data-dir={user_data_dir}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        # Wait for Streamlit & CDP to respond
        for _ in range(30):
            try:
                if requests.get("http://localhost:8505/_stcore/health", timeout=1).status_code == 200:
                    break
            except Exception:
                time.sleep(1)

        ws_url = None
        for _ in range(20):
            try:
                targets = requests.get("http://localhost:9229/json/list", timeout=1).json()
                for t in targets:
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        ws_url = t["webSocketDebuggerUrl"]
                        break
                if ws_url:
                    break
            except Exception:
                time.sleep(0.5)

        if not ws_url:
            raise RuntimeError("Could not connect to Chrome DevTools WebSocket.")

        asyncio.run(_capture_all(ws_url))
    finally:
        br_proc.terminate()
        st_proc.terminate()


if __name__ == "__main__":
    main()
