from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import sys
import time
from typing import Any

import httpx

from .config import settings
from .db import db

log = logging.getLogger("osint")


async def _send_alerts(case_id: int, summary: str) -> None:
    if settings.get("alert_windows_toast", True) and sys.platform == "win32":
        try:
            ps = (
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
                "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent(0);"
                f"$t.GetElementsByTagName('text').Item(0).AppendChild($t.CreateTextNode('OsintHunter Watchlist #{case_id}: {summary[:120]}')) | Out-Null;"
                "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('OsintHunter').Show($t)"
            )
            subprocess.Popen(["powershell", "-NoProfile", "-Command", ps], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    discord_url = (settings.get("alert_discord_webhook") or "").strip()
    if discord_url:
        try:
            async with httpx.AsyncClient(timeout=10.0) as c:
                await c.post(discord_url, json={"content": f"**OsintHunter Watchlist #{case_id}**\n{summary}"})
        except Exception:
            pass

    tg_tok = (settings.get("alert_telegram_token") or "").strip()
    tg_chat = (settings.get("alert_telegram_chat_id") or "").strip()
    if tg_tok and tg_chat:
        try:
            async with httpx.AsyncClient(timeout=10.0) as c:
                await c.post(
                    f"https://api.telegram.org/bot{tg_tok}/sendMessage",
                    json={"chat_id": tg_chat, "text": f"OsintHunter Watchlist #{case_id}: {summary}"},
                )
        except Exception:
            pass


class WatchlistManager:
    def __init__(self, engine=None):
        self.engine = engine
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    def start(self) -> None:
        if self._task and not self._task.done():
            return
        self._stop.clear()
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._stop.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                now = time.time()
                for wl in db.list_watchlists():
                    if wl.get("enabled") and wl.get("next_run", 0) <= now:
                        await self.run_now(wl["case_id"])
            except Exception as exc:
                log.debug("Watchlist loop error: %s", exc)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=60.0)
            except asyncio.TimeoutError:
                pass

    async def run_now(self, case_id: int) -> dict[str, Any]:
        g_before = db.graph(case_id)
        before_ids = {e["id"] for e in g_before["entities"]}
        roots = [e for e in g_before["entities"] if e.get("root")]

        if self.engine and roots:
            for r in roots[:3]:
                self.engine.start_scan(case_id, r["id"], None, 0)

        g_after = db.graph(case_id)
        after_ids = {e["id"] for e in g_after["entities"]}
        added = sorted(after_ids - before_ids)
        diff = {"added_count": len(added), "added": added[:20], "checked_at": time.time()}

        wl = db.get_watchlist(case_id) or {"interval_hours": 24.0}
        now = time.time()
        next_run = now + float(wl.get("interval_hours") or 24.0) * 3600
        with db.lock:
            db.conn.execute(
                "UPDATE watchlists SET last_run=?, next_run=?, last_diff_json=? WHERE case_id=?",
                (now, next_run, json.dumps(diff), case_id),
            )
            db._commit()

        if added:
            await _send_alerts(case_id, f"{len(added)} nuevas entidades detectadas.")
        return diff
