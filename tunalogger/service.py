"""Bileşenleri ayrı süreçlerde çalıştırır ve durursa yeniden başlatır."""
import logging
import multiprocessing
import signal
import threading
import time
from importlib import import_module

from . import archive
from .common import Config, setup_logging

mp = multiprocessing.get_context("spawn")  # Windows ve Linux'ta aynı davranış


def child(module, path, stop):
    """Her bileşen ayrı süreçtir: ağır bir panel sorgusu log alımını yavaşlatmaz."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # kapanışı ana süreç yönetir
    parent = multiprocessing.parent_process()

    def watch():
        while parent.is_alive():
            time.sleep(1)
        stop.set()
    threading.Thread(target=watch, daemon=True).start()
    import_module(f"tunalogger.{module}").main(Config(path), stop)


def run(cfg):
    setup_logging(cfg, "service")
    archive.init_keys(cfg, ["tunalogger"])
    stop, procs = mp.Event(), {}
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # systemctl stop: tamponlar yazılıp düzgün kapanır
    try:
        while True:
            for m in ("collector", "indexer", "web", *(["hotspot"] if cfg.hotspot["enabled"] else [])):
                p = procs.get(m)
                if p and p.is_alive():
                    continue
                if p:
                    logging.error("%s durdu (kod %s), yeniden başlatılıyor", m, p.exitcode)
                    time.sleep(2)
                procs[m] = mp.Process(target=child, args=(m, str(cfg.path), stop), name=m)
                procs[m].start()
            time.sleep(2)
    except KeyboardInterrupt:
        logging.info("Kapatılıyor")
        stop.set()
        for p in procs.values():
            p.join(15)
