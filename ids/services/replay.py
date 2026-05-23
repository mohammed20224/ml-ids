import csv
import random
import threading
import time

from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from ..models import Alert, CapturedTraffic, DetectionLog
from .ml import Predictor

_replay_thread = None
_stop_event = threading.Event()


def is_running():
    return _replay_thread is not None and _replay_thread.is_alive()


def start_replay(csv_path):
    global _replay_thread
    if is_running():
        return
    _stop_event.clear()
    _replay_thread = threading.Thread(target=_replay_loop, args=(csv_path,), daemon=True)
    _replay_thread.start()


def stop_replay():
    _stop_event.set()


def _replay_loop(csv_path):
    predictor = Predictor()
    try:
        with open(csv_path, "r") as f:
            reader = csv.DictReader(f)
            for row in reader:
                if _stop_event.is_set():
                    break
                close_old_connections()
                try:
                    packet = _row_to_packet(row)
                    prediction, confidence = predictor.predict(packet)

                    record = CapturedTraffic.objects.create(
                        src_ip=packet["src_ip"],
                        dst_ip=packet["dst_ip"],
                        protocol=packet["protocol"],
                        src_port=packet["src_port"],
                        dst_port=packet["dst_port"],
                        length=packet["length"],
                        rate=packet["rate"],
                        label=prediction,
                        confidence=confidence,
                        is_attack=prediction != "Normal",
                        severity=_get_severity(confidence, prediction),
                    )
                    DetectionLog.objects.create(
                        traffic=record,
                        prediction=prediction,
                        confidence=confidence,
                        note="CSV Replay",
                    )
                    if prediction != "Normal":
                        Alert.objects.create(
                            level="RED" if prediction == "Attack" else "YELLOW",
                            message=f"Detected: {prediction}",
                            attack_type=prediction,
                            confidence=confidence,
                            traffic=record,
                        )
                except Exception:
                    pass
                time.sleep(0.5)
    except Exception:
        pass


def _row_to_packet(row):
    try:
        src_ip = row.get("srcip") or row.get("src_ip") or "0.0.0.0"
        dst_ip = row.get("dstip") or row.get("dst_ip") or "0.0.0.0"
        protocol = row.get("protocol") or "TCP"
        src_port = int(row.get("srcport") or row.get("src_port") or 0) % 65536
        dst_port = int(row.get("dstport") or row.get("dst_port") or 0) % 65536
        length = int(row.get("length") or row.get("pktlen") or 100)
        rate = float(row.get("rate") or row.get("bytes") or 1)
    except (ValueError, TypeError):
        src_port = random.randint(1024, 65535)
        dst_port = random.randint(1, 65535)
        length = random.randint(60, 1600)
        rate = random.uniform(1, 200)

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "rate": rate,
    }


def _get_severity(confidence, prediction):
    if prediction == "Attack":
        return "Critical" if confidence > 0.8 else "High"
    if prediction == "Suspicious":
        return "Medium" if confidence > 0.6 else "Low"
    return "Low"
