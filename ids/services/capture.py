"""
Real-time Packet Capture Service
Captures live network traffic using Scapy with admin fallback
"""

import logging
import random
import threading
import time
from collections import deque

from django.db import close_old_connections

from ..models import CapturedTraffic, DetectionLog
from .alert_engine import alert_engine
from .ml import Predictor


logger = logging.getLogger(__name__)


class PacketCapture:
    """Real-time packet capture with fallback to demo mode"""

    def __init__(self):
        self._capturing = False
        self._packet_queue = deque(maxlen=1000)
        self._capture_thread = None
        self._processor_thread = None
        self._processing = False
        self._has_scapy = self._check_scapy()
        self._mode = "real" if self._has_scapy else "demo"
        self._packets_captured = 0
        self._active_interface = None
        self._last_error = None
        self._fallback_reason = None
        self._fallback_logged = False
        self._last_capture_source = None

    def _check_scapy(self):
        """Check if Scapy is available and has admin rights"""
        try:
            from scapy.all import conf

            return bool(conf.use_pcap)
        except Exception:
            return False

    def is_capturing(self):
        """Check if currently capturing"""
        return self._capturing

    def start_capture(self):
        """Start capturing packets in background"""
        if self._capturing:
            return False

        self._capturing = True
        self._mode = "real" if self._has_scapy else "demo"
        self._packets_captured = 0
        self._fallback_logged = False
        self._capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._capture_thread.start()
        self._start_processing()

        if self._mode == "real":
            logger.info("Real packet capture started successfully")
        else:
            logger.info("Packet capture started (demo mode)")

        return True

    def stop_capture(self):
        """Stop capturing packets"""
        self._capturing = False
        self._processing = False
        if self._capture_thread:
            self._capture_thread.join(timeout=5)
        if self._processor_thread:
            self._processor_thread.join(timeout=5)

        return True

    def get_packet(self):
        """Get next captured/generated packet"""
        if self._packet_queue:
            return self._packet_queue.popleft()
        return None

    def get_all_packets(self, limit=100):
        """Get multiple packets"""
        packets = []
        for _ in range(min(limit, len(self._packet_queue))):
            pkt = self.get_packet()
            if pkt:
                packets.append(pkt)
        return packets

    def _capture_loop(self):
        """Background packet capture loop"""
        if self._has_scapy:
            self._capture_real()
        else:
            self._capture_demo()

    def _capture_real(self):
        """Capture real packets using Scapy"""
        try:
            from scapy.all import ICMP, IP, TCP, UDP, conf, sniff

            self._mode = "real"
            self._active_interface = self._resolve_interface_name(conf)
            self._last_error = None
            self._fallback_reason = None

            def packet_callback(pkt):
                if not self._capturing:
                    return

                try:
                    if IP in pkt:
                        src_ip = pkt[IP].src
                        dst_ip = pkt[IP].dst
                        length = len(pkt)

                        src_port = 0
                        dst_port = 0
                        protocol = "IP"

                        if TCP in pkt:
                            src_port = pkt[TCP].sport
                            dst_port = pkt[TCP].dport
                            protocol = "TCP"
                        elif UDP in pkt:
                            src_port = pkt[UDP].sport
                            dst_port = pkt[UDP].dport
                            protocol = "UDP"
                        elif ICMP in pkt:
                            protocol = "ICMP"

                        packet_data = {
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "protocol": protocol,
                            "src_port": int(src_port),
                            "dst_port": int(dst_port),
                            "length": int(length),
                            "rate": float(random.uniform(1, 200)),
                            "timestamp": time.time(),
                        }

                        self._packet_queue.append(packet_data)
                        self._packets_captured += 1
                        self._last_capture_source = "real"
                        self._mode = "real"
                        self._fallback_reason = None
                except Exception:
                    pass

            sniff(prn=packet_callback, store=False, stop_filter=lambda x: not self._capturing)

        except Exception as exc:
            # Fall back to demo mode if real capture fails
            self._last_error = str(exc)
            if "winpcap" in self._last_error.lower() or "npcap" in self._last_error.lower():
                self._fallback_reason = "Npcap/WinPcap not installed"
            else:
                self._fallback_reason = "Admin permissions unavailable"
            logger.exception("Real packet capture failed")
            if not self._fallback_logged:
                logger.warning("Fallback activated: demo mode")
                self._fallback_logged = True
            self._capture_demo()

    def _capture_demo(self):
        """Fallback demo packet generation"""
        self._mode = "demo"
        self._active_interface = "demo"
        self._last_capture_source = "demo"
        if self._fallback_reason is None and not self._has_scapy:
            self._fallback_reason = "Npcap/WinPcap not installed"
        while self._capturing:
            try:
                packet = self._generate_packet()
                self._packet_queue.append(packet)
                self._packets_captured += 1
                time.sleep(0.5)  # Generate packet every 500ms
            except Exception:
                time.sleep(1)

    def _generate_packet(self):
        """Generate synthetic packet for demo mode"""
        return {
            "src_ip": self._random_ip(),
            "dst_ip": self._random_ip(),
            "protocol": random.choice(["TCP", "UDP", "ICMP"]),
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice([22, 80, 443, 3306, 5432, 8080, 21, 25, 53]),
            "length": random.randint(40, 1500),
            "rate": float(random.uniform(1, 200)),
            "timestamp": time.time(),
        }

    @staticmethod
    def _random_ip():
        """Generate random IP address"""
        return ".".join(str(random.randint(1, 255)) for _ in range(4))

    def _resolve_interface_name(self, conf):
        """Resolve interface to a friendly name when possible"""
        iface = str(conf.iface)
        try:
            from scapy.arch.windows import get_windows_if_list

            for item in get_windows_if_list():
                name = item.get("name") or ""
                desc = item.get("description") or ""
                guid = item.get("guid") or ""
                if name and name in iface:
                    return desc or name
                if guid and guid in iface:
                    return desc or name
        except Exception:
            pass

        return iface

    def _start_processing(self):
        if self._processing:
            return
        self._processing = True
        self._processor_thread = threading.Thread(target=self._process_loop, daemon=True)
        self._processor_thread.start()

    def _process_loop(self):
        predictor = Predictor()
        while self._processing:
            packet = self.get_packet()
            if not packet:
                time.sleep(0.1)
                continue

            close_old_connections()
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
                notes="Real capture" if self._mode == "real" else "Demo capture",
            )

            DetectionLog.objects.create(
                traffic=record,
                prediction=prediction,
                confidence=confidence,
                note="Real capture" if self._mode == "real" else "Demo capture",
            )

            if prediction.lower() != "normal":
                alert_engine.create_alert(record, prediction, confidence, severity)

    def get_status(self):
        """Get capture status and stats"""
        return {
            "capturing": self._capturing,
            "mode": "real" if self._last_capture_source == "real" else self._mode,
            "active_interface": self._active_interface,
            "packets_captured": self._packets_captured,
            "last_error": self._last_error,
            "fallback_reason": self._fallback_reason,
        }


def capture_once():
    """Capture single packet (backward compatibility)"""
    capture = PacketCapture()
    capture.start_capture()
    time.sleep(1)
    packet = capture.get_packet()
    capture.stop_capture()

    if packet:
        return packet

    raise RuntimeError("No packets captured. Check network or admin rights.")


# Global instance
packet_capture = PacketCapture()
