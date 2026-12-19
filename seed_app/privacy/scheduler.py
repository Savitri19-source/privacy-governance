"""In-process daemon scheduler for retention ticks and CLI runner."""

import argparse
import json
import os
import threading

from . import clock, config, db, retention

_LOCK = threading.Lock()
_STOP_EVENT = threading.Event()
_THREAD: threading.Thread | None = None
_STATUS: dict = {
    "enabled": False,
    "interval_seconds": 30,
    "last_tick_at": None,
    "last_tick_ok": None,
    "last_error_kind": None,
}


def _get_interval() -> int:
    try:
        val = int(os.environ.get("PG_SCHEDULER_INTERVAL", "30"))
    except ValueError:
        val = 30
    return max(1, val)


def _persist_status(status_obj: dict) -> None:
    try:
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            db.set_setting(conn, "scheduler_status", json.dumps(status_obj, sort_keys=True), clock.real_now_iso())
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _log_generic_error(err_kind: str) -> None:
    log_path = config.get_app_log_path()
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"{clock.real_now_iso()} ERROR scheduler_tick_failed kind={err_kind}\n")
    except OSError:
        pass


def _run_one_tick() -> None:
    ts = clock.real_now_iso()
    try:
        if os.environ.get("PG_TEST_MODE") == "1" and os.environ.get("PG_TEST_FAULT") == "scheduler_tick_error":
            raise RuntimeError("injected_scheduler_fault")
        retention.tick(actor="system:retention")
        with _LOCK:
            _STATUS["last_tick_at"] = ts
            _STATUS["last_tick_ok"] = True
            _STATUS["last_error_kind"] = None
            snap = dict(_STATUS)
        _persist_status(snap)
    except retention.TickInProgressError:
        pass
    except Exception as exc:
        err_kind = type(exc).__name__
        _log_generic_error(err_kind)
        with _LOCK:
            _STATUS["last_tick_at"] = ts
            _STATUS["last_tick_ok"] = False
            _STATUS["last_error_kind"] = err_kind
            snap = dict(_STATUS)
        _persist_status(snap)


def _loop() -> None:
    while not _STOP_EVENT.is_set():
        _run_one_tick()
        interval = _get_interval()
        if _STOP_EVENT.wait(timeout=interval):
            break


def start() -> None:
    """Start the background retention scheduler thread if not already running."""
    global _THREAD
    with _LOCK:
        if _THREAD is not None and _THREAD.is_alive():
            return
        _STOP_EVENT.clear()
        interval = _get_interval()
        _STATUS["enabled"] = True
        _STATUS["interval_seconds"] = interval
        _THREAD = threading.Thread(target=_loop, name="pg-retention-scheduler", daemon=True)
        _THREAD.start()


def stop(timeout: float = 5.0) -> None:
    """Signal the background retention scheduler thread to stop and wait."""
    global _THREAD
    _STOP_EVENT.set()
    with _LOCK:
        t = _THREAD
        _STATUS["enabled"] = False
    if t is not None and t.is_alive():
        t.join(timeout=timeout)
    with _LOCK:
        _THREAD = None


def get_status() -> dict:
    with _LOCK:
        return dict(_STATUS)


def main() -> None:
    parser = argparse.ArgumentParser(description="Retention scheduler CLI")
    parser.add_argument("--once", action="store_true", help="Run one retention tick and exit")
    parser.add_argument("--dry-run", action="store_true", help="Evaluate without writing any changes")
    args = parser.parse_args()
    if not args.once:
        parser.error("Use --once to run a single tick")
    res = retention.tick(dry_run=args.dry_run, actor="system:retention")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
