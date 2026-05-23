import random
import threading
import time

from django.db import close_old_connections

from ..models import Alert, CapturedTraffic, DetectionLog
from .ml import Predictor

_attack_thread = None
_stop_event = threading.Event()


def simulate_ddos():
    """Simulate DDoS attack pattern"""
    _run_attack_simulation("DDoS", _ddos_packets, 5)


def simulate_port_scan():
    """Simulate Port Scan attack"""
    _run_attack_simulation("PortScan", _port_scan_packets, 3)


def simulate_brute_force():
    """Simulate Brute Force attack"""
    _run_attack_simulation("BruteForce", _brute_force_packets, 4)


def simulate_malware():
    """Simulate Malware traffic"""
    _run_attack_simulation("Malware", _malware_packets, 3)


def _run_attack_simulation(attack_type, packet_gen, count):
    global _attack_thread
    if _attack_thread is not None and _attack_thread.is_alive():
        return

    _stop_event.clear()
    _attack_thread = threading.Thread(
        target=_attack_loop, args=(attack_type, packet_gen, count), daemon=True
    )
    _attack_thread.start()


def _attack_loop(attack_type, packet_gen, count):
    predictor = Predictor()
    for _ in range(count):
        if _stop_event.is_set():
            break
        close_old_connections()

        packet = packet_gen()
        prediction, confidence, severity = predictor.predict(packet)

        record = CapturedTraffic.objects.create(
            src_ip=packet["src_ip"],
            dst_ip=packet["dst_ip"],
            protocol=packet["protocol"],
            src_port=packet["src_port"],
            dst_port=packet["dst_port"],
            length=packet["length"],
            rate=packet["rate"],
            label=attack_type,
            confidence=min(confidence + 0.2, 1.0),
            is_attack=True,
            severity=severity,
        )
        DetectionLog.objects.create(
            traffic=record,
            prediction=attack_type,
            confidence=record.confidence,
            note=f"Simulated {attack_type}",
        )
        Alert.objects.create(
            level="RED",
            message=f"⚠ Possible {attack_type} Detected",
            attack_type=attack_type,
            confidence=record.confidence,
            traffic=record,
        )
        time.sleep(0.3)


def _ddos_packets():
    """Generate DDoS-like packet"""
    return {
        "src_ip": f"192.168.{random.randint(1, 255)}.{random.randint(1, 254)}",
        "dst_ip": "10.0.0.100",
        "protocol": "UDP",
        "src_port": random.randint(1024, 65535),
        "dst_port": 53,
        "length": random.randint(1400, 1600),
        "rate": random.uniform(150, 300),
    }


def _port_scan_packets():
    """Generate Port Scan-like packet"""
    return {
        "src_ip": f"192.168.{random.randint(1, 255)}.{random.randint(1, 254)}",
        "dst_ip": "10.0.0.100",
        "protocol": "TCP",
        "src_port": random.randint(1024, 65535),
        "dst_port": random.choice([22, 23, 25, 80, 443, 3306, 3389]),
        "length": random.randint(40, 60),
        "rate": random.uniform(5, 30),
    }


def _brute_force_packets():
    """Generate Brute Force-like packet"""
    return {
        "src_ip": f"192.168.{random.randint(1, 255)}.{random.randint(1, 254)}",
        "dst_ip": "10.0.0.100",
        "protocol": "TCP",
        "src_port": random.randint(1024, 65535),
        "dst_port": random.choice([22, 3389, 445]),
        "length": random.randint(50, 100),
        "rate": random.uniform(80, 180),
    }


def _malware_packets():
    """Generate Malware-like packet"""
    return {
        "src_ip": f"192.168.{random.randint(1, 255)}.{random.randint(1, 254)}",
        "dst_ip": f"10.0.{random.randint(1, 255)}.{random.randint(1, 254)}",
        "protocol": "TCP",
        "src_port": random.randint(1024, 65535),
        "dst_port": random.choice([80, 443, 8080, 8443]),
        "length": random.randint(500, 1400),
        "rate": random.uniform(50, 150),
    }
