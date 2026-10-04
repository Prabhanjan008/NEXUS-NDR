"""
NEXUS-NDR — Real Packet to Flow Aggregation Engine (Phase 5)
Converts real captured packets into network flows based on the standard 5-tuple:
(source_ip, destination_ip, source_port, destination_port, protocol).
Aggregates packet metrics, calculates flow statistics, manages flow timeouts,
and persists completed flows into the database as LIVE NetworkEvents.
"""

import os
import sys
import time
import uuid
import logging
import ipaddress
import threading
from datetime import datetime
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional, Any

# Ensure backend root is on sys.path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from sqlalchemy.orm import Session
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.device import Device

# Configure logger
logger = logging.getLogger("nexus.flow_aggregator")
if not logger.handlers:
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s"))
    logger.addHandler(h)
    logger.setLevel(logging.INFO)

# Optional Scapy import
try:
    import scapy.all as scapy
    SCAPY_AVAILABLE = True
except ImportError:
    scapy = None
    SCAPY_AVAILABLE = False


# Protocol mapping
PROTO_MAP = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
    89: "OSPF",
}


def is_ip_internal(ip_str: str) -> bool:
    """Checks whether an IP address is private, loopback, or link-local."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False


@dataclass
class FlowRecord:
    """Represents the real-time aggregated state of a network flow."""
    source_ip: str
    destination_ip: str
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: str
    packet_count: int
    byte_count: int
    first_seen: float
    last_seen: float
    is_finalized: bool = False

    @property
    def key(self) -> Tuple[str, str, Optional[int], Optional[int], str]:
        """5-Tuple identifying the flow."""
        return (
            self.source_ip,
            self.destination_ip,
            self.source_port,
            self.destination_port,
            self.protocol,
        )

    @property
    def duration(self) -> float:
        """Flow duration in seconds (minimum 0.001s)."""
        return max(0.001, self.last_seen - self.first_seen)

    @property
    def duration_ms(self) -> float:
        return self.duration * 1000.0

    @property
    def packets_per_sec(self) -> float:
        return round(self.packet_count / self.duration, 2)

    @property
    def bytes_per_sec(self) -> float:
        return round(self.byte_count / self.duration, 2)

    @property
    def traffic_scope(self) -> str:
        src_internal = is_ip_internal(self.source_ip)
        dst_internal = is_ip_internal(self.destination_ip)
        return "INTERNAL" if (src_internal and dst_internal) else "EXTERNAL"


class FlowAggregator:
    """
    Stateful engine that aggregates raw packets into completed network flows.
    Tracks active 5-tuple conversations and finalizes flows on inactivity timeout.
    """

    def __init__(
        self,
        inactivity_timeout: float = 5.0,
        db_session: Optional[Session] = None,
        session_id: Optional[str] = None,
    ):
        self.inactivity_timeout = inactivity_timeout
        self._external_db = db_session
        self.session_id = session_id
        self._lock = threading.RLock()

        # Flow tracking structures
        self.active_flows: Dict[Tuple, FlowRecord] = {}
        self.completed_flows: List[FlowRecord] = []

        # Real operational metrics
        self.packets_received: int = 0
        self.flows_created: int = 0
        self.flows_written_to_db: int = 0
        self.last_sweep_time: float = time.time()

    def get_statistics(self) -> Dict[str, Any]:
        """Returns verified real-time flow engine statistics."""
        with self._lock:
            return {
                "packets_received": self.packets_received,
                "active_flows": len(self.active_flows),
                "completed_flows": len(self.completed_flows) + self.flows_written_to_db,
                "flows_written_to_database": self.flows_written_to_db,
                "inactivity_timeout_sec": self.inactivity_timeout,
            }

    def print_status(self):
        """Prints formatted real-time statistics according to specification."""
        stats = self.get_statistics()
        print("\n" + "=" * 55)
        print("[NEXUS FLOW ENGINE] REAL-TIME TELEMETRY")
        print("=" * 55)
        print("PACKET CAPTURE ACTIVE")
        print(f"PACKETS RECEIVED: {stats['packets_received']}")
        print(f"ACTIVE FLOWS: {stats['active_flows']}")
        print(f"COMPLETED FLOWS: {stats['completed_flows']}")
        print(f"FLOWS WRITTEN TO DATABASE: {stats['flows_written_to_database']}")
        print("=" * 55 + "\n")

    def process_packet(self, pkt) -> Optional[FlowRecord]:
        """
        Parses a Scapy packet, extracts its 5-tuple, updates flow state,
        and periodically sweeps timed-out flows.
        """
        if not SCAPY_AVAILABLE:
            return None

        now = time.time()

        src_ip = None
        dst_ip = None
        proto = "OTHER"
        src_port = None
        dst_port = None
        pkt_len = len(pkt)
        is_fin_rst = False

        # 1. Parse Network Layer (IPv4 / IPv6)
        if pkt.haslayer(scapy.IP):
            ip_layer = pkt[scapy.IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = PROTO_MAP.get(ip_layer.proto, f"IP-{ip_layer.proto}")
        elif pkt.haslayer(scapy.IPv6):
            ip6 = pkt[scapy.IPv6]
            src_ip = ip6.src
            dst_ip = ip6.dst
            proto = PROTO_MAP.get(ip6.nh, f"IPv6-{ip6.nh}")
        else:
            # Non-IP packet (ARP, etc.) — skipped for L3/L4 5-tuple flow aggregation
            return None

        # 2. Parse Transport Layer (TCP / UDP / ICMP)
        if pkt.haslayer(scapy.TCP):
            tcp = pkt[scapy.TCP]
            src_port = tcp.sport
            dst_port = tcp.dport
            proto = "TCP"
            # TCP FIN (0x01) or RST (0x04) flags signal connection teardown
            flags = getattr(tcp, "flags", 0)
            if flags & 0x01 or flags & 0x04:
                is_fin_rst = True
        elif pkt.haslayer(scapy.UDP):
            udp = pkt[scapy.UDP]
            src_port = udp.sport
            dst_port = udp.dport
            proto = "UDP"
        elif pkt.haslayer(scapy.ICMP) or pkt.haslayer(scapy.ICMPv6EchoRequest):
            proto = "ICMP"
            src_port = None
            dst_port = None

        flow_key = (src_ip, dst_ip, src_port, dst_port, proto)

        with self._lock:
            self.packets_received += 1

            # 3. Update or Instantiate Active Flow
            if flow_key in self.active_flows:
                flow = self.active_flows[flow_key]
                flow.packet_count += 1
                flow.byte_count += pkt_len
                flow.last_seen = now
            else:
                flow = FlowRecord(
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    source_port=src_port,
                    destination_port=dst_port,
                    protocol=proto,
                    packet_count=1,
                    byte_count=pkt_len,
                    first_seen=now,
                    last_seen=now,
                )
                self.active_flows[flow_key] = flow
                self.flows_created += 1

            # If TCP connection finished (FIN/RST), finalize immediately
            if is_fin_rst:
                self._finalize_flow(flow_key)

            # 4. Periodically sweep expired flows (every 1 second or every 50 packets)
            if (now - self.last_sweep_time >= 1.0) or (self.packets_received % 50 == 0):
                self.sweep_timed_out_flows()
                self.last_sweep_time = now

            return flow

    def _finalize_flow(self, key: Tuple):
        """Moves an active flow to the completed list."""
        if key in self.active_flows:
            flow = self.active_flows.pop(key)
            flow.is_finalized = True
            self.completed_flows.append(flow)

    def sweep_timed_out_flows(self, force_all: bool = False) -> List[FlowRecord]:
        """
        Finalizes flows that have exceeded the inactivity timeout.
        If force_all is True, flushes all active flows regardless of timeout.
        """
        now = time.time()
        with self._lock:
            expired_keys = []
            for key, flow in list(self.active_flows.items()):
                if force_all or (now - flow.last_seen >= self.inactivity_timeout):
                    expired_keys.append(key)

            completed_batch = []
            for key in expired_keys:
                flow = self.active_flows.pop(key, None)
                if flow:
                    flow.is_finalized = True
                    self.completed_flows.append(flow)
                    completed_batch.append(flow)

            return completed_batch

    def flush_completed_to_database(self, db: Optional[Session] = None) -> int:
        """
        Persists all completed flows into the database as NetworkEvent records
        with source_type = 'LIVE'.
        """
        with self._lock:
            if not self.completed_flows:
                return 0
            flows_to_insert = list(self.completed_flows)
            self.completed_flows.clear()

        owns_session = False
        if db is None:
            if self._external_db is not None:
                db = self._external_db
            else:
                db = SessionLocal()
                owns_session = True

        inserted_count = 0
        try:
            # Map of known/created devices in this flush
            device_cache = {}

            events_to_insert = []
            for flow in flows_to_insert:
                # 1. Resolve Device for source_ip
                src_ip = flow.source_ip
                if src_ip not in device_cache:
                    dev = db.query(Device).filter(Device.ip_address == src_ip).first()
                    if not dev:
                        clean_ip = src_ip.replace(".", "-").replace(":", "-")
                        dev = Device(
                            id=str(uuid.uuid4()),
                            device_id=f"DEV-{clean_ip}",
                            ip_address=src_ip,
                            mac_address="UNKNOWN",
                            hostname="UNKNOWN",
                            device_type="HOST",
                            status="ACTIVE",
                            source_type="LIVE",
                        )
                        db.add(dev)
                        db.flush()
                    device_cache[src_ip] = dev.id

                source_dev_id = device_cache[src_ip]

                # 2. Build NetworkEvent record (default ports to 0 for ICMP/other protocols without ports)
                event = NetworkEvent(
                    id=str(uuid.uuid4()),
                    session_id=self.session_id,
                    timestamp=datetime.utcfromtimestamp(flow.first_seen),
                    source_device_id=source_dev_id,
                    source_ip=flow.source_ip,
                    destination_ip=flow.destination_ip,
                    source_port=flow.source_port if flow.source_port is not None else 0,
                    destination_port=flow.destination_port if flow.destination_port is not None else 0,
                    protocol=flow.protocol,
                    packet_count=flow.packet_count,
                    byte_count=flow.byte_count,
                    duration=round(flow.duration, 4),
                    duration_ms=round(flow.duration_ms, 2),
                    packets_per_sec=flow.packets_per_sec,
                    bytes_per_sec=flow.bytes_per_sec,
                    traffic_scope=flow.traffic_scope,
                    is_external=(flow.traffic_scope == "EXTERNAL"),
                    source_type="LIVE",
                )
                events_to_insert.append(event)

            if events_to_insert:
                db.bulk_save_objects(events_to_insert)
                db.commit()
                inserted_count = len(events_to_insert)
                with self._lock:
                    self.flows_written_to_db += inserted_count
                logger.info(f"Persisted {inserted_count} completed LIVE flows to database.")

                # Update session counters in DB if session is active
                if self.session_id:
                    try:
                        from app.services.session_service import session_service
                        tot_pkts = sum(e.packet_count for e in events_to_insert)
                        tot_bytes = sum(e.byte_count for e in events_to_insert)
                        session_service.update_session_counts(
                            session_id=self.session_id,
                            added_flows=len(events_to_insert),
                            added_packets=tot_pkts,
                            added_bytes=tot_bytes,
                            db=db,
                        )
                    except Exception as sce:
                        logger.debug(f"Error updating session counts: {sce}")

                # Real-Time Live Anomaly Detection (Phase 10)
                try:
                    from app.services.realtime_detection_service import realtime_detection_service
                    if realtime_detection_service.is_ready:
                        scored_results = realtime_detection_service.score_batch(events_to_insert, db=db)
                        if scored_results:
                            anom_count = sum(1 for r in scored_results if r["decision"] == "ANOMALOUS")
                            logger.info(
                                f"[REALTIME DETECTION] Scored {len(scored_results)} new LIVE flows. "
                                f"Anomalies: {anom_count} | Normal: {len(scored_results) - anom_count}"
                            )
                except Exception as ml_err:
                    logger.error(
                        f"[REALTIME DETECTION] Real-time detection error (packet capture continuing): {ml_err}"
                    )

        except Exception as e:
            db.rollback()
            # Restore flows if insert failed
            with self._lock:
                self.completed_flows = flows_to_insert + self.completed_flows
            logger.error(f"Error persisting completed flows to database: {e}")
            raise
        finally:
            if owns_session:
                db.close()

        return inserted_count

    def flush_all(self, db: Optional[Session] = None) -> int:
        """Sweeps all active flows and commits them to the database."""
        self.sweep_timed_out_flows(force_all=True)
        return self.flush_completed_to_database(db=db)


def run_live_flow_engine(
    iface: Optional[str] = None,
    packet_count: int = 25,
    timeout_sec: Optional[int] = 10,
    inactivity_timeout: float = 3.0,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    """
    Executes a complete Phase 5 Real Packet-to-Flow capture session:
    1. Sniffs real packets using Scapy.
    2. Aggregates packets into 5-tuple flows.
    3. Finalizes timed-out flows.
    4. Persists completed flows to the database with source_type='LIVE'.
    """
    from app.services.packet_capture import get_default_interface, check_pcap_environment

    env = check_pcap_environment()
    if not env["scapy_installed"] or not env["pcap_available"]:
        raise RuntimeError(f"Packet capture environment not ready: {env['detail']}")

    target_iface = iface or get_default_interface()
    aggregator = FlowAggregator(inactivity_timeout=inactivity_timeout, db_session=db)

    print("\n" + "=" * 60)
    print("NEXUS-NDR — REAL PACKET-TO-FLOW ENGINE (PHASE 5)")
    print("=" * 60)
    print(f"Interface        : {target_iface}")
    print(f"Target Packets   : {packet_count if packet_count > 0 else 'Continuous'}")
    print(f"Inactivity Window: {inactivity_timeout}s")
    print("=" * 60)
    print("PACKET CAPTURE ACTIVE")

    def scapy_packet_handler(pkt):
        flow = aggregator.process_packet(pkt)
        if flow:
            sport = flow.source_port or "-"
            dport = flow.destination_port or "-"
            print(
                f"[FLOW PKT #{aggregator.packets_received:3d}] "
                f"{flow.protocol:<4} {flow.source_ip}:{sport} -> {flow.destination_ip}:{dport} "
                f"| Pkts={flow.packet_count} Bytes={flow.byte_count}"
            )

    try:
        scapy.sniff(
            iface=target_iface,
            prn=scapy_packet_handler,
            store=False,
            count=packet_count if packet_count > 0 else 0,
            timeout=timeout_sec,
        )
    except KeyboardInterrupt:
        print("\n[!] Live flow capture interrupted by user.")
    except Exception as e:
        logger.error(f"Error during packet capture: {e}")
        raise

    # Finalize remaining active flows and commit to database
    print("\n[+] Finalizing active flows and writing to database...")
    flows_written = aggregator.flush_all(db=db)

    aggregator.print_status()

    return {
        "status": "COMPLETE",
        "interface": target_iface,
        "packets_captured": aggregator.packets_received,
        "flows_created": aggregator.flows_created,
        "flows_written_to_db": flows_written,
        "database_inserts_successful": flows_written > 0,
        "source_type": "LIVE",
        "sample_data_used": False,
    }


# ============================================================================
# PHASE 6: CONTINUOUS LIVE FLOW ENGINE
# ============================================================================

class ContinuousLiveMonitor:
    """
    Manages continuous live network flow monitoring and periodic database ingestion.
    Runs until explicitly stopped via API, CLI, or Ctrl+C.
    Ensures single active sniffer instance and graceful finalization of active flows.
    """

    def __init__(self):
        self.status = "STOPPED"  # STOPPED, STARTING, RUNNING, STOPPING, ERROR
        self.current_session_id: Optional[str] = None
        self.selected_interface: Optional[str] = None
        self.started_at: Optional[datetime] = None
        self.stopped_at: Optional[datetime] = None
        self.last_error: Optional[str] = None

        self._aggregator: Optional[FlowAggregator] = None
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._flusher_thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()


    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            now = datetime.utcnow()
            duration_sec = 0.0
            if self.started_at:
                end_time = self.stopped_at or now
                duration_sec = round((end_time - self.started_at).total_seconds(), 2)

            pkts = self._aggregator.packets_received if self._aggregator else 0
            active = len(self._aggregator.active_flows) if self._aggregator else 0
            completed = (len(self._aggregator.completed_flows) + self._aggregator.flows_written_to_db) if self._aggregator else 0
            written = self._aggregator.flows_written_to_db if self._aggregator else 0

            return {
                "status": self.status,
                "session_id": self.current_session_id,
                "selected_interface": self.selected_interface,
                "packets_received": pkts,
                "active_flows": active,
                "completed_flows": completed,
                "flows_written_to_database": written,
                "capture_duration_sec": duration_sec,
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "stopped_at": self.stopped_at.isoformat() if self.stopped_at else None,
                "last_error": self.last_error,
                "source_type": "LIVE",
            }

    def _sniff_worker(self, target_iface: str):
        try:
            def _pkt_callback(pkt):
                if self._aggregator:
                    self._aggregator.process_packet(pkt)
                return None

            while not self._stop_event.is_set():
                scapy.sniff(
                    iface=target_iface,
                    prn=_pkt_callback,
                    store=False,
                    timeout=1.0,
                    stop_filter=lambda p: self._stop_event.is_set(),
                )
        except Exception as e:
            with self._lock:
                self.status = "ERROR"
                self.last_error = str(e)
            logger.error(f"[LIVE MONITOR] Sniffer error: {e}")

    def _periodic_flusher(self):
        """Periodically sweeps expired flows, flushes them to DB, and logs runtime statistics."""
        last_stat_report = time.time()
        while not self._stop_event.is_set():
            time.sleep(1.0)
            if self._aggregator and self.status == "RUNNING":
                try:
                    self._aggregator.sweep_timed_out_flows()
                    if self._aggregator.completed_flows:
                        written = self._aggregator.flush_completed_to_database()
                        if written > 0:
                            logger.info(
                                f"[LIVE MONITOR] Persisted {written} completed flows. "
                                f"Total DB flows: {self._aggregator.flows_written_to_db} | "
                                f"Packets: {self._aggregator.packets_received}"
                            )

                    now = time.time()
                    if now - last_stat_report >= 3.0:
                        last_stat_report = now
                        duration = round((datetime.utcnow() - self.started_at).total_seconds(), 1) if self.started_at else 0.0
                        st = self.get_status()
                        stat_msg = (
                            f"[LIVE MONITOR] Running | Interface: {st['selected_interface']} | "
                            f"Packets: {st['packets_received']} | Active Flows: {st['active_flows']} | "
                            f"Completed: {st['completed_flows']} | Written to DB: {st['flows_written_to_database']} | "
                            f"Duration: {duration}s"
                        )
                        print(stat_msg)
                        logger.info(stat_msg)
                except Exception as e:
                    logger.error(f"[LIVE MONITOR] Periodic flush error: {e}")

    def start_monitoring(
        self,
        iface: Optional[str] = None,
        inactivity_timeout: float = 2.0,
    ) -> Dict[str, Any]:
        with self._lock:
            if self.status in ("RUNNING", "STARTING"):
                return {
                    "status": self.status,
                    "message": "Live monitor is already active",
                    "interface": self.selected_interface,
                    "packets_received": self._aggregator.packets_received if self._aggregator else 0,
                    "flows_written_to_database": self._aggregator.flows_written_to_db if self._aggregator else 0,
                }
            self.status = "STARTING"
            self.last_error = None

        from app.services.packet_capture import get_default_interface, check_pcap_environment

        env = check_pcap_environment()
        if not env["scapy_installed"] or not env["pcap_available"]:
            with self._lock:
                self.status = "ERROR"
                self.last_error = f"Packet driver unavailable: {env['detail']}"
            raise RuntimeError(self.last_error)

        target_iface = iface or get_default_interface()
        if not target_iface:
            with self._lock:
                self.status = "ERROR"
                self.last_error = "No valid network interface detected"
            raise ValueError(self.last_error)

        # Create persistent isolated monitoring session (Phase 14)
        from app.services.session_service import session_service
        new_session = session_service.create_session(interface=target_iface)

        with self._lock:
            self.current_session_id = new_session.id
            self.selected_interface = target_iface
            self.started_at = new_session.started_at
            self.stopped_at = None
            self._aggregator = FlowAggregator(
                inactivity_timeout=inactivity_timeout,
                session_id=new_session.id,
            )
            self._stop_event.clear()
            self.status = "RUNNING"

        print("\n" + "=" * 55)
        print("[LIVE MONITOR]")
        print("Capture started (NEW ISOLATED SESSION)")
        print(f"Session ID: {new_session.id}")
        print(f"Interface : {target_iface}")
        print("=" * 55 + "\n")
        logger.info(f"[LIVE MONITOR] Capture started. Session ID: {new_session.id} on Interface: {target_iface}")

        # Start sniffer in daemon thread
        self._worker_thread = threading.Thread(
            target=self._sniff_worker,
            args=(target_iface,),
            daemon=True,
            name="nexus-continuous-sniffer",
        )
        self._worker_thread.start()

        # Start periodic flusher thread
        self._flusher_thread = threading.Thread(
            target=self._periodic_flusher,
            daemon=True,
            name="nexus-periodic-flusher",
        )
        self._flusher_thread.start()

        return self.get_status()

    def stop_monitoring(self) -> Dict[str, Any]:
        with self._lock:
            if self.status == "STOPPED":
                return self.get_status()
            self.status = "STOPPING"
            stopping_session_id = self.current_session_id

        logger.info("[LIVE MONITOR] Stopping continuous capture and finalizing active flows...")
        self._stop_event.set()

        # Wait for sniffer worker
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)

        # Final sweep and flush of all remaining flows
        if self._aggregator:
            try:
                self._aggregator.flush_all()
            except Exception as e:
                logger.error(f"[LIVE MONITOR] Error in final flush: {e}")

        # Finalize and persist monitoring session (Phase 14)
        if stopping_session_id:
            try:
                from app.services.session_service import session_service
                session_service.stop_session(
                    session_id=stopping_session_id,
                    packet_count=self._aggregator.packets_received if self._aggregator else 0,
                    flow_count=self._aggregator.flows_written_to_db if self._aggregator else 0,
                )
            except Exception as se:
                logger.error(f"[LIVE MONITOR] Error stopping session {stopping_session_id}: {se}")

        with self._lock:
            self.stopped_at = datetime.utcnow()
            self.status = "STOPPED"

        duration = (self.stopped_at - self.started_at).total_seconds() if self.started_at else 0.0

        # Print final required statistics
        print("\n" + "=" * 55)
        print("[LIVE MONITOR] CAPTURE STOPPED")
        print("=" * 55)
        print(f"SESSION ID: {stopping_session_id}")
        print(f"PACKETS RECEIVED: {self._aggregator.packets_received if self._aggregator else 0}")
        print(f"ACTIVE FLOWS: 0")
        print(f"COMPLETED FLOWS: {self._aggregator.flows_created if self._aggregator else 0}")
        print(f"FLOWS WRITTEN TO DATABASE: {self._aggregator.flows_written_to_db if self._aggregator else 0}")
        print(f"CAPTURE DURATION: {duration:.2f}s")
        print("=" * 55 + "\n")

        return self.get_status()


# Singleton continuous live monitor instance
live_monitor = ContinuousLiveMonitor()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="NEXUS-NDR Phase 6 Continuous Live Flow Engine")
    parser.add_argument("-m", "--continuous", action="store_true", help="Run continuous live monitoring until Ctrl+C")
    parser.add_argument("-i", "--iface", type=str, default=None, help="Network interface name")
    parser.add_argument("-c", "--count", type=int, default=25, help="Number of packets to capture (finite mode)")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="Capture timeout in seconds")
    parser.add_argument("--inactivity", type=float, default=2.0, help="Flow inactivity timeout in seconds")

    args = parser.parse_args()

    if args.continuous:
        print("\nStarting NEXUS-NDR Continuous Live Monitoring Mode...")
        print("Press Ctrl+C to halt monitoring and finalize active flows.\n")
        try:
            live_monitor.start_monitoring(iface=args.iface, inactivity_timeout=args.inactivity)
            while live_monitor.status in ("RUNNING", "STARTING"):
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[!] Ctrl+C detected. Shutting down gracefully...")
            live_monitor.stop_monitoring()
        except Exception as e:
            print(f"\n[ERROR] Monitor error: {e}")
            live_monitor.stop_monitoring()
    else:
        result = run_live_flow_engine(
            iface=args.iface,
            packet_count=args.count,
            timeout_sec=args.timeout,
            inactivity_timeout=args.inactivity,
        )
        print(f"\nFinal Result: {result}")

