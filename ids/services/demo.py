import random
import threading
import time

from django.conf import settings
from django.db import close_old_connections

from ..models import Alert, CapturedTraffic, DetectionLog
from .ml import Predictor

_demo_thread = None
_stop_event = threading.Event()


def is_running():
    return _demo_thread is not None and _demo_thread.is_alive()


def start_demo():
    global _demo_thread
    if is_running():
        return
    _stop_event.clear()
    _demo_thread = threading.Thread(target=_demo_loop, daemon=True)
    _demo_thread.start()


def stop_demo():
    _stop_event.set()


def _demo_loop():
    predictor = Predictor()
    while not _stop_event.is_set():
        close_old_connections()
        packet = _generate_packet()
        prediction, confidence, severity = predictor.predict(packet)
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
            severity=severity,
            is_attack=prediction.lower() != "normal",
        )
        DetectionLog.objects.create(
            traffic=record,
            prediction=prediction,
            confidence=confidence,
            note="Demo mode",
        )
        if prediction.lower() != "normal":
            Alert.objects.create(
                level="RED" if severity == "Critical" else "YELLOW",
                message=f"Possible {prediction} detected",
                attack_type=prediction,
                confidence=confidence,
            )
        time.sleep(settings.DEMO_INTERVAL_SECONDS)


def generate_once():
    predictor = Predictor()
    packet = _generate_packet()
    prediction, confidence, severity = predictor.predict(packet)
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
        severity=severity,
        is_attack=prediction.lower() != "normal",
    )
    DetectionLog.objects.create(
        traffic=record,
        prediction=prediction,
        confidence=confidence,
        note="Demo mode",
    )
    if prediction.lower() != "normal":
        Alert.objects.create(
            level="RED" if severity == "Critical" else "YELLOW",
            message=f"Possible {prediction} detected",
            attack_type=prediction,
            confidence=confidence,
        )
    return record


def _generate_packet():
    protocols = ["TCP", "UDP", "ICMP"]
    suspicious_ports = [22, 23, 3389, 445, 80, 443]
    src_port = random.randint(1024, 65535)
    dst_port = random.choice(suspicious_ports + [53, 8080, 3306, 5000])
    length = random.randint(60, 1600)
    rate = random.uniform(1, 200)

    return {
        "src_ip": f"192.168.1.{random.randint(2, 254)}",
        "dst_ip": f"10.0.0.{random.randint(2, 254)}",
        "protocol": random.choice(protocols),
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "rate": round(rate, 2),
    }
