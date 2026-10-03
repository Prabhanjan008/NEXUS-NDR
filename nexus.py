#!/usr/bin/env python
"""
NEXUS-NDR Unified Command Line Interface
Usage:
    nexus live-monitor             # Continuous live flow ingestion (Phase 6)
    nexus live-flow [--count 20]   # Finite packet-to-flow test (Phase 5)
    nexus packet-capture           # Raw Scapy packet capture (Phase 4)
    nexus interfaces               # List detected network interfaces
    nexus status                   # System health and database status
    nexus traffic                  # Live traffic telemetry and metrics
"""
import sys
import os
import argparse

# Ensure backend is on PYTHONPATH
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend"))

def cmd_live_monitor(args):
    from app.services.flow_aggregator import live_monitor
    import time

    print("\n" + "=" * 60)
    print("NEXUS-NDR — CONTINUOUS LIVE MONITOR (PHASE 6)")
    print("=" * 60)
    print(f"Interface: {args.iface or 'AUTO'}")
    print(f"Inactivity Timeout: {args.inactivity}s")
    print("Source Type: LIVE")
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

def cmd_live_flow(args):
    from app.services.flow_aggregator import run_live_flow_engine
    result = run_live_flow_engine(
        iface=args.iface,
        packet_count=args.count,
        timeout_sec=args.timeout,
        inactivity_timeout=args.inactivity,
    )
    print(f"\nCompleted: {result}")

def cmd_packet_capture(args):
    from app.services.packet_capture import capture_service
    print(f"\nStarting Scapy packet capture ({args.count} packets)...")
    res = capture_service.start_capture(iface=args.iface, count=args.count, timeout=args.timeout, blocking=True)
    print(f"Captured: {res.get('packets_captured', 0)} packets")

def cmd_interfaces(args):
    from app.services.packet_capture import list_network_interfaces, get_default_interface
    ifaces = list_network_interfaces()
    default_iface = get_default_interface()
    print("\n" + "=" * 60)
    print("DETECTED NETWORK INTERFACES")
    print("=" * 60)
    print(f"Default Interface: {default_iface}\n")
    for i in ifaces:
        ips = ", ".join(i.get("ips", [])) or "None"
        print(f"  • {i['name']:<25} ({i.get('description', '')})")
        print(f"    IPs: {ips}")
    print("=" * 60 + "\n")

def cmd_status(args):
    from app.core.database import SessionLocal
    from app.models.network_event import NetworkEvent
    from app.models.device import Device
    db = SessionLocal()
    live_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
    test_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
    dev_count = db.query(Device).count()
    db.close()
    print("\n" + "=" * 60)
    print("NEXUS-NDR OPERATING STATUS")
    print("=" * 60)
    print(f"DATABASE:            CONNECTED")
    print(f"LIVE FLOWS IN DB:    {live_count}")
    print(f"TEST FLOWS IN DB:    {test_count}")
    print(f"MONITORED DEVICES:   {dev_count}")
    print(f"ENGINE STATUS:       READY (Phase 7 Real Live ML Pipeline Active)")
    print("=" * 60 + "\n")

def cmd_features(args):
    from app.services.ml_feature_service import ml_feature_service
    print("\nExtracting Phase 7 ML Feature Pipeline metrics from verified LIVE database records...")
    res = ml_feature_service.extract_live_features(scaler_type=args.scaler)
    
    print("\n" + "=" * 65)
    print("NEXUS-NDR — REAL LIVE ML FEATURE PIPELINE (PHASE 7)")
    print("=" * 65)
    print(f"TOTAL LIVE RECORDS:        {res.total_live_records}")
    print(f"VALID ML RECORDS:          {res.valid_ml_records}")
    print(f"INVALID RECORDS:           {res.invalid_records}")
    print(f"EXCLUDED RECORDS:          {res.excluded_records}")
    print(f"TEST RECORDS USED:         {res.test_records_used} (STRICTLY ZERO)")
    print(f"FEATURE ROWS CREATED:      {len(res.event_ids)}")
    print(f"FEATURE COLUMNS ({len(res.feature_columns)}):")
    for i, col in enumerate(res.feature_columns, 1):
        print(f"  {i}. {col}")
    print(f"\nSCALER TYPE:               {res.scaler_type.upper()}")
    print("CATEGORICAL ENCODING MAPS:")
    for cat_name, mapping in res.categorical_mappings.items():
        print(f"  • {cat_name}: {mapping}")
    
    print("\nFEATURE STATISTICS (REAL LIVE DATA):")
    fmt = "  {:<24} | Min: {:<10.4f} | Max: {:<12.4f} | Mean: {:<12.4f} | Median: {:<10.4f} | Std: {:<10.4f}"
    for col, st in res.feature_statistics.items():
        print(fmt.format(col, st["minimum"], st["maximum"], st["mean"], st["median"], st["std"]))
    print("=" * 65 + "\n")

def main():
    parser = argparse.ArgumentParser(prog="nexus", description="NEXUS-NDR Command Line Interface")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # live-monitor
    p_mon = subparsers.add_parser("live-monitor", help="Continuous live flow ingestion")
    p_mon.add_argument("-i", "--iface", type=str, default=None, help="Network interface")
    p_mon.add_argument("--inactivity", type=float, default=2.0, help="Inactivity timeout")
    p_mon.set_defaults(func=cmd_live_monitor)

    # live-flow
    p_flow = subparsers.add_parser("live-flow", help="Finite packet-to-flow aggregation test")
    p_flow.add_argument("-i", "--iface", type=str, default=None, help="Network interface")
    p_flow.add_argument("-c", "--count", type=int, default=20, help="Packet count")
    p_flow.add_argument("-t", "--timeout", type=int, default=10, help="Timeout in seconds")
    p_flow.add_argument("--inactivity", type=float, default=2.0, help="Inactivity timeout")
    p_flow.set_defaults(func=cmd_live_flow)

    # packet-capture
    p_cap = subparsers.add_parser("packet-capture", help="Raw Scapy packet capture")
    p_cap.add_argument("-i", "--iface", type=str, default=None, help="Network interface")
    p_cap.add_argument("-c", "--count", type=int, default=10, help="Packet count")
    p_cap.add_argument("-t", "--timeout", type=int, default=10, help="Timeout in seconds")
    p_cap.set_defaults(func=cmd_packet_capture)

    # interfaces
    p_if = subparsers.add_parser("interfaces", help="List detected network interfaces")
    p_if.set_defaults(func=cmd_interfaces)

    # features
    p_feat = subparsers.add_parser("features", help="Extract and display Phase 7 ML feature metrics")
    p_feat.add_argument("-s", "--scaler", type=str, default="robust", choices=["robust", "standard"], help="Scaler type")
    p_feat.set_defaults(func=cmd_features)

    # status
    p_st = subparsers.add_parser("status", help="System health status")
    p_st.set_defaults(func=cmd_status)

    args = parser.parse_args()
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
