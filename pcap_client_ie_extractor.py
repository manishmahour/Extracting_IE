#!/usr/bin/env python3
"""
PCAP Client IE & Fingerprint Extractor
Extracts client 802.11 management frame Information Elements (IEs) and DHCP fingerprints,
mapping them to a C-compatible stats_arg_t structure format.
"""

import sys
import os
import argparse
import json
import csv
import struct
from collections import defaultdict
from datetime import datetime

# Import Scapy
try:
    from scapy.all import rdpcap, PcapReader, Dot11, Dot11Elt, Dot11Auth, Dot11AssoResp, Dot11ReassoResp, DHCP, BOOTP, RadioTap
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

# Collected IE Tags list (standardized in user request)
COLLECTED_TAGS = {
    0: "SSID",
    1: "Supported Rates",
    45: "HT Capabilities",
    48: "RSN (WPA2/WPA3)",
    127: "Extended Capabilities",
    191: "VHT Capabilities",
    221: "Vendor Specific",
    255: "HE Capabilities"  # extension id 35
}

# 802.11 Subtype mapping to human names and Event IDs
# Event IDs map to stats_arg_t event types
SUBTYPE_INFO = {
    0:  {"name": "AssocReq",    "event_id": 3},
    1:  {"name": "AssocResp",   "event_id": 4},
    2:  {"name": "ReassocReq",  "event_id": 5},
    3:  {"name": "ReassocResp", "event_id": 6},
    4:  {"name": "ProbeReq",    "event_id": 0},
    5:  {"name": "ProbeResp",   "event_id": 1},
    10: {"name": "Disassoc",    "event_id": 8},
    11: {"name": "Auth",        "event_id": 2},
    12: {"name": "Deauth",      "event_id": 7},
}

# Well-known Vendor OUIs  →  vendor name
VENDOR_OUI = {
    "00:50:f2": "Microsoft",
    "00:17:f2": "Apple",
    "00:10:18": "Broadcom",
    "00:03:7f": "Atheros",
    "00:40:96": "Cisco/Aironet",
    "00:90:4c": "Epigram/Broadcom",
    "00:0b:86": "Aruba Networks",
    "8c:fd:f0": "Qualcomm",
    "00:1a:11": "Google",
    "00:0c:e7": "Ruckus",
    "00:13:92": "Ruckus Wireless",
    "00:1a:1e": "Cisco Systems",
    "00:26:cb": "Cisco Systems",
}

# ANSI colors for printing
class Colours:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    GREY    = "\033[90m"

def coloured(text, colour, use_colour=True):
    if not use_colour:
        return text
    return f"{colour}{text}{Colours.RESET}"

# Render beautiful text table
def render_table(headers, rows, use_colour=True, title=None):
    if not rows:
        return "(no data)\n"
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))

    lines = []
    if title:
        bar = "═" * (sum(widths) + 3 * len(widths) + 1)
        lines.append(coloured(f"╔{bar}╗", Colours.CYAN, use_colour))
        title_pad = title.center(len(bar))
        lines.append(coloured(f"║{title_pad}║", Colours.BOLD, use_colour))
        lines.append(coloured(f"╠{bar}╣", Colours.CYAN, use_colour))

    top = "┌" + "┬".join("─" * (w + 2) for w in widths) + "┐"
    mid = "├" + "┼".join("─" * (w + 2) for w in widths) + "┤"
    bot = "└" + "┴".join("─" * (w + 2) for w in widths) + "┘"

    lines.append(coloured(top, Colours.GREY, use_colour))
    lines.append(coloured("│ " + " │ ".join(f"{coloured(h, Colours.BOLD, use_colour):<{widths[i] + (len(coloured(h, Colours.BOLD, use_colour)) - len(h)) if use_colour else widths[i]}}" for i, h in enumerate(headers)) + " │", Colours.GREY, use_colour))
    lines.append(coloured(mid, Colours.GREY, use_colour))

    for row in rows:
        parts = ["│"]
        for i, cell in enumerate(row):
            parts.append(f" {str(cell):<{widths[i]}} │")
        lines.append("".join(parts))

    lines.append(coloured(bot, Colours.GREY, use_colour))
    return "\n".join(lines) + "\n"

# Helper to pack a C struct timespec
def pack_timespec(sec, nsec, timespec_64=True):
    return struct.pack("q q" if timespec_64 else "i i", sec, nsec)

# Parse C struct format and size
def get_struct_format(packed=False, dev_stats_len=16, mac_len=18, max_ie_data_len=256, max_ie_order_len=64, timespec_64=True):
    ts_fmt = "q q" if timespec_64 else "i i"
    prefix = "=" if packed else "@"
    # Layout of stats_arg_t
    fmt = (
        f"{prefix} "
        f"{mac_len}s "            # mac_str
        f"{mac_len}s "            # ap_mac_str
        f"I "                     # vap_index
        f"I "                     # radio_index
        f"i "                     # channel_utilization
        f"{dev_stats_len}s "      # dev (dev_stats_t)
        f"{ts_fmt} "              # total_connected_time
        f"{ts_fmt} "              # total_disconnected_time
        f"i "                     # event
        f"I "                     # status_code
        f"i "                     # dhcp_event
        f"i "                     # dhcp_msg_type
        f"64s "                   # dhcp_hostname
        f"128s "                  # dhcp_vendor_class
        f"128s "                  # dhcp_param_list
        f"B "                     # frame_type
        f"i "                     # rssi
        f"H "                     # seq_number
        f"{ts_fmt} "              # frame_timestamp
        f"H "                     # ie_data_len
        f"{max_ie_data_len}s "    # ie_data
        f"{max_ie_order_len}s "   # ie_order
        f"B"                      # vendor_ie_count
    )
    return fmt

def extract_ies_from_packet(pkt, max_vendor_ies=5):
    """Walk the Dot11Elt chain to construct ie_data, ie_order, and pre-filter vendor ie count."""
    ie_order_list = []
    collected_ies = bytearray()
    vendor_ie_count = 0
    vendor_ies_collected_count = 0
    vendor_names_list = []

    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        tag = elt.ID
        val = bytes(elt.info) if elt.info else b""
        ie_len = len(val)
        ie_order_list.append(tag)

        # 1. Standard tags: 0 (SSID), 1 (Rates), 45 (HT Caps), 48 (RSN), 127 (Ext Caps), 191 (VHT Caps)
        if tag in (0, 1, 45, 48, 127, 191):
            collected_ies.extend(struct.pack('B B', tag, ie_len) + val)

        # 2. Tag 221 (Vendor Specific) with WPA/WPS filter
        elif tag == 221:
            vendor_ie_count += 1
            # Check if WPA/WPS filtered (OUI: 00:50:f2, Type: 1 (WPA) or 4 (WPS))
            is_wpa_wps = False
            oui_str = ""
            if len(val) >= 4:
                oui = val[:3]
                oui_type = val[3]
                oui_str = ":".join(f"{b:02x}" for b in oui)
                if oui == b'\x00\x50\xf2' and oui_type in (1, 4):
                    is_wpa_wps = True
            
            if not is_wpa_wps:
                vendor_name = VENDOR_OUI.get(oui_str.lower(), "Unknown")
                vendor_names_list.append(vendor_name)
                if vendor_ies_collected_count < max_vendor_ies:
                    collected_ies.extend(struct.pack('B B', tag, ie_len) + val)
                    vendor_ies_collected_count += 1

        # 3. Tag 255 (Extension IE) with Extension ID 35 (HE Capabilities)
        elif tag == 255:
            if len(val) >= 1 and val[0] == 35:
                collected_ies.extend(struct.pack('B B', tag, ie_len) + val)

        elt = elt.payload.getlayer(Dot11Elt)

    ie_order = "-".join(str(t) for t in ie_order_list)
    vendor_names = ", ".join(vendor_names_list) if vendor_names_list else "None"
    return bytes(collected_ies), ie_order, vendor_ie_count, vendor_names

def extract_dhcp_options(pkt):
    """Extract DHCP options 12, 60, 55 and message type."""
    dhcp_info = {
        "hostname": "",
        "vendor_class": "",
        "param_list": "",
        "msg_type": 0
    }
    
    if not pkt.haslayer(DHCP):
        return None
        
    options = pkt[DHCP].options
    for opt in options:
        if not isinstance(opt, tuple):
            continue
        opt_name, opt_val = opt[0], opt[1]
        
        if opt_name == 'message-type':
            dhcp_info["msg_type"] = int(opt_val)
        elif opt_name == 'hostname':
            try:
                dhcp_info["hostname"] = opt_val.decode('utf-8', errors='replace')
            except Exception:
                dhcp_info["hostname"] = str(opt_val)
        elif opt_name == 'vendor_class_id':
            try:
                dhcp_info["vendor_class"] = opt_val.decode('utf-8', errors='replace')
            except Exception:
                dhcp_info["vendor_class"] = str(opt_val)
        elif opt_name == 'param_req_list':
            dhcp_info["param_list"] = ",".join(str(x) for x in opt_val)
            
    return dhcp_info

def parse_pcap(pcap_path, max_vendor_ies=5):
    """First pass to identify clients/APs and extract DHCP fingerprints.
       Second pass to extract 802.11 management frames and enrich them."""
    
    print("[+] Reading PCAP (Pass 1: Identifying clients and DHCP fingerprints)...")
    packets = rdpcap(pcap_path)
    
    client_macs = set()
    ap_macs = set()
    dhcp_profiles = {}  # client_mac -> dhcp_info
    
    # State machine for connection times
    conn_start_time = {}   # client_mac -> float timestamp
    total_conn_time = defaultdict(float)  # client_mac -> float seconds
    disconn_start_time = {} # client_mac -> float timestamp
    total_disconn_time = defaultdict(float) # client_mac -> float seconds
    
    # Pass 1: Identify MAC categories and capture DHCP details
    for pkt in packets:
        # 1. Identify Client / AP roles
        if pkt.haslayer(Dot11):
            subtype = pkt.subtype
            # ProbeReq (4), AssocReq (0), ReassocReq (2) are sent by Clients
            if subtype in (0, 2, 4):
                if pkt.addr2: client_macs.add(pkt.addr2.lower())
                if pkt.addr1 and pkt.addr1 != "ff:ff:ff:ff:ff:ff":
                    ap_macs.add(pkt.addr1.lower())
            # Beacon (8), ProbeResp (5) are sent by APs
            elif subtype in (5, 8):
                if pkt.addr2: ap_macs.add(pkt.addr2.lower())
                if pkt.addr1 and pkt.addr1 != "ff:ff:ff:ff:ff:ff":
                    client_macs.add(pkt.addr1.lower())

        # 2. Extract DHCP Options
        if pkt.haslayer(DHCP) and pkt.haslayer(BOOTP):
            chaddr = pkt[BOOTP].chaddr
            if chaddr:
                mac_str = ":".join(f"{b:02x}" for b in chaddr[:6]).lower()
                dhcp_info = extract_dhcp_options(pkt)
                if dhcp_info:
                    client_macs.add(mac_str)
                    # Initialize or update client DHCP profile
                    if mac_str not in dhcp_profiles:
                        dhcp_profiles[mac_str] = {
                            "hostname": "",
                            "vendor_class": "",
                            "param_list": "",
                            "msg_type": 0
                        }
                    # Update fields if present
                    for k, v in dhcp_info.items():
                        if v:
                            dhcp_profiles[mac_str][k] = v

    print(f"  → Found {len(client_macs)} unique Client MACs")
    print(f"  → Found {len(ap_macs)} unique AP MACs")
    print(f"  → Extracted DHCP fingerprints for {len(dhcp_profiles)} clients")

    print("[+] Reading PCAP (Pass 2: Extracting 802.11 management frames and tracking connections)...")
    events = []
    
    for i, pkt in enumerate(packets):
        if not pkt.haslayer(Dot11):
            continue
            
        subtype = pkt.subtype
        if subtype not in SUBTYPE_INFO:
            continue  # ignore non-IE management frames or data frames
            
        # Determine roles
        src = pkt.addr2.lower() if pkt.addr2 else ""
        dst = pkt.addr1.lower() if pkt.addr1 else ""
        
        mac_str = ""
        ap_mac_str = ""
        
        if subtype in (0, 2, 4):  # Client to AP (AssocReq, ReassocReq, ProbeReq)
            mac_str = src
            ap_mac_str = dst
        elif subtype in (1, 3, 5):  # AP to Client (AssocResp, ReassocResp, ProbeResp)
            mac_str = dst
            ap_mac_str = src
        elif subtype == 11:  # Auth
            # Directional deduction
            if src in client_macs:
                mac_str = src
                ap_mac_str = dst
            elif dst in client_macs:
                mac_str = dst
                ap_mac_str = src
            elif dst in ap_macs:
                mac_str = src
                ap_mac_str = dst
            elif src in ap_macs:
                mac_str = dst
                ap_mac_str = src
            else:
                # Default fallback based on Scapy sequence number
                try:
                    auth = pkt.getlayer(Dot11Auth)
                    if auth.seqnum % 2 == 1:
                        mac_str = src
                        ap_mac_str = dst
                    else:
                        mac_str = dst
                        ap_mac_str = src
                except Exception:
                    mac_str = src
                    ap_mac_str = dst
        else: # Deauth/Disassoc
            if src in client_macs:
                mac_str = src
                ap_mac_str = dst
            else:
                mac_str = dst
                ap_mac_str = src

        if not mac_str:
            continue
            
        # Update connection times state machine
        pkt_time = float(pkt.time)
        status_code = 0
        
        # Extract status code
        if subtype in (1, 3): # AssocResp/ReassocResp
            try:
                status_code = pkt.getlayer(Dot11AssoResp).status if subtype == 1 else pkt.getlayer(Dot11ReassoResp).status
            except Exception:
                pass
        elif subtype == 11: # Auth
            try:
                status_code = pkt.getlayer(Dot11Auth).status
            except Exception:
                pass
                
        # Connection state transitions
        if subtype in (1, 3) and status_code == 0:  # Success Assoc/Reassoc Response
            if conn_start_time.get(mac_str) is None:
                conn_start_time[mac_str] = pkt_time
                if disconn_start_time.get(mac_str) is not None:
                    total_disconn_time[mac_str] += pkt_time - disconn_start_time[mac_str]
                    disconn_start_time[mac_str] = None
        elif subtype in (10, 12):  # Deauth / Disassoc
            if conn_start_time.get(mac_str) is not None:
                total_conn_time[mac_str] += pkt_time - conn_start_time[mac_str]
                conn_start_time[mac_str] = None
                disconn_start_time[mac_str] = pkt_time
                
        # Calculate times for this frame
        current_conn = total_conn_time[mac_str]
        if conn_start_time.get(mac_str) is not None:
            current_conn += pkt_time - conn_start_time[mac_str]
            
        current_disconn = total_disconn_time[mac_str]
        if disconn_start_time.get(mac_str) is not None:
            current_disconn += pkt_time - disconn_start_time[mac_str]
            
        # Extract RSSI
        rssi = -100
        if pkt.haslayer(RadioTap):
            rt = pkt[RadioTap]
            if hasattr(rt, 'dBm_AntSignal') and rt.dBm_AntSignal is not None:
                rssi = rt.dBm_AntSignal
            elif hasattr(rt, 'dB_AntSignal') and rt.dB_AntSignal is not None:
                rssi = rt.dB_AntSignal

        # Extract sequence number
        seq_number = 0
        if hasattr(pkt, 'SC') and pkt.SC is not None:
            seq_number = pkt.SC >> 4

        # Extract IEs
        ie_data, ie_order, vendor_ie_count, vendor_names = extract_ies_from_packet(pkt, max_vendor_ies=max_vendor_ies)
        
        # Retrieve DHCP profile details
        dp = dhcp_profiles.get(mac_str, {"hostname": "", "vendor_class": "", "param_list": "", "msg_type": 0})
        
        # Build event record
        event_rec = {
            "mac_str": mac_str,
            "ap_mac_str": ap_mac_str,
            "vap_index": 0,
            "radio_index": 0,
            "channel_utilization": 0,
            "total_connected_time_sec": int(current_conn),
            "total_connected_time_nsec": int((current_conn - int(current_conn)) * 1e9),
            "total_disconnected_time_sec": int(current_disconn),
            "total_disconnected_time_nsec": int((current_disconn - int(current_disconn)) * 1e9),
            "event": SUBTYPE_INFO[subtype]["event_id"],
            "status_code": status_code,
            "dhcp_event": dp["msg_type"],
            "dhcp_msg_type": dp["msg_type"],
            "dhcp_hostname": dp["hostname"],
            "dhcp_vendor_class": dp["vendor_class"],
            "dhcp_param_list": dp["param_list"],
            "frame_type": subtype,
            "rssi": rssi,
            "seq_number": seq_number,
            "frame_time_sec": int(pkt_time),
            "frame_time_nsec": int((pkt_time - int(pkt_time)) * 1e9),
            "ie_data_len": len(ie_data),
            "ie_data": ie_data,
            "ie_order": ie_order,
            "vendor_ie_count": vendor_ie_count,
            "vendor_names": vendor_names,
            "frame_name": SUBTYPE_INFO[subtype]["name"]
        }
        
        events.append(event_rec)
        
    return events

def serialize_bin(events, args, struct_fmt):
    """Serialize event list into packed binary records matching stats_arg_t."""
    bin_data = bytearray()
    
    mac_len = args.mac_len
    dev_stats_len = args.dev_stats_len
    max_ie_data_len = args.max_ie_len
    max_ie_order_len = args.max_ie_order_len
    
    dummy_dev = b'\x00' * dev_stats_len
    
    for ev in events:
        try:
            packed_rec = struct.pack(
                struct_fmt,
                ev["mac_str"].encode('utf-8')[:mac_len].ljust(mac_len, b'\x00'),
                ev["ap_mac_str"].encode('utf-8')[:mac_len].ljust(mac_len, b'\x00'),
                ev["vap_index"],
                ev["radio_index"],
                ev["channel_utilization"],
                dummy_dev,
                ev["total_connected_time_sec"], ev["total_connected_time_nsec"],
                ev["total_disconnected_time_sec"], ev["total_disconnected_time_nsec"],
                ev["event"],
                ev["status_code"],
                ev["dhcp_event"],
                ev["dhcp_msg_type"],
                ev["dhcp_hostname"].encode('utf-8')[:64].ljust(64, b'\x00'),
                ev["dhcp_vendor_class"].encode('utf-8')[:128].ljust(128, b'\x00'),
                ev["dhcp_param_list"].encode('utf-8')[:128].ljust(128, b'\x00'),
                ev["frame_type"],
                ev["rssi"],
                ev["seq_number"],
                ev["frame_time_sec"], ev["frame_time_nsec"],
                ev["ie_data_len"],
                ev["ie_data"][:max_ie_data_len].ljust(max_ie_data_len, b'\x00'),
                ev["ie_order"].encode('utf-8')[:max_ie_order_len].ljust(max_ie_order_len, b'\x00'),
                ev["vendor_ie_count"]
            )
            bin_data.extend(packed_rec)
        except Exception as ex:
            print(f"[-] Error packing record for {ev['mac_str']}: {ex}", file=sys.stderr)
            
    return bytes(bin_data)

# TLV Types Mapping
# Type ID -> (Field Name, Type Format/Type)
TLV_DEFS = {
    1:  ("mac_str", "string"),
    2:  ("ap_mac_str", "string"),
    3:  ("vap_index", "uint32"),
    4:  ("radio_index", "uint32"),
    5:  ("channel_utilization", "int32"),
    6:  ("total_connected_time_sec", "int64"),
    7:  ("total_connected_time_nsec", "int64"),
    8:  ("total_disconnected_time_sec", "int64"),
    9:  ("total_disconnected_time_nsec", "int64"),
    10: ("event", "int32"),
    11: ("status_code", "uint32"),
    12: ("dhcp_event", "int32"),
    13: ("dhcp_msg_type", "int32"),
    14: ("dhcp_hostname", "string"),
    15: ("dhcp_vendor_class", "string"),
    16: ("dhcp_param_list", "string"),
    17: ("frame_type", "uint8"),
    18: ("rssi", "int32"),
    19: ("seq_number", "uint16"),
    20: ("frame_time_sec", "int64"),
    21: ("frame_time_nsec", "int64"),
    22: ("ie_data", "bytes"),
    23: ("ie_order", "string"),
    24: ("vendor_ie_count", "uint8"),
    100:("event_record", "container")
}

def pack_tlv_field(type_id, value, value_type):
    """Pack a single field into TLV format: Type (1B) + Length (2B) + Value"""
    if value_type == "string":
        val_bytes = str(value).encode('utf-8', errors='replace')
    elif value_type == "bytes":
        val_bytes = bytes(value)
    elif value_type == "uint32":
        val_bytes = struct.pack("!I", int(value))
    elif value_type == "int32":
        val_bytes = struct.pack("!i", int(value))
    elif value_type == "uint16":
        val_bytes = struct.pack("!H", int(value))
    elif value_type == "uint8":
        val_bytes = struct.pack("!B", int(value))
    elif value_type == "int64":
        val_bytes = struct.pack("!q", int(value))
    elif value_type == "container":
        val_bytes = bytes(value)
    else:
        raise ValueError(f"Unknown value type: {value_type}")
        
    return struct.pack("!B H", type_id, len(val_bytes)) + val_bytes

def serialize_tlv(events):
    """Serialize the list of events into a stream of container TLVs."""
    tlv_stream = bytearray()
    
    for ev in events:
        event_fields_data = bytearray()
        for type_id, (field_name, field_type) in TLV_DEFS.items():
            if type_id == 100:
                continue # Skip container itself
            if field_name in ev:
                field_val = ev[field_name]
                # Skip empty values for strings/bytes to keep size compact
                if field_val == "" or field_val == b"":
                    continue
                packed_field = pack_tlv_field(type_id, field_val, field_type)
                event_fields_data.extend(packed_field)
                
        # Wrap all event fields in a container TLV of type 100
        container_tlv = pack_tlv_field(100, event_fields_data, "container")
        tlv_stream.extend(container_tlv)
        
    return bytes(tlv_stream)

def decode_tlv_stream(data, indent=""):
    """Recursively decodes a TLV stream and prints it in human-readable format."""
    offset = 0
    while offset < len(data):
        if offset + 3 > len(data):
            print(f"{indent}[Error] Incomplete TLV header at offset {offset}")
            break
            
        type_id, val_len = struct.unpack_from("!B H", data, offset)
        offset += 3
        
        if offset + val_len > len(data):
            print(f"{indent}[Error] Incomplete Value field for Type {type_id} (len={val_len})")
            break
            
        val_bytes = data[offset : offset + val_len]
        offset += val_len
        
        if type_id in TLV_DEFS:
            field_name, field_type = TLV_DEFS[type_id]
            if field_type == "container":
                print(f"{indent}Type {type_id:3d} [{coloured(field_name, Colours.CYAN)}]: Length {val_len}")
                decode_tlv_stream(val_bytes, indent + "  ")
            else:
                decoded_val = ""
                if field_type == "string":
                    decoded_val = val_bytes.decode('utf-8', errors='replace')
                    decoded_val = f"'{decoded_val}'"
                elif field_type == "bytes":
                    decoded_val = val_bytes.hex()
                elif field_type == "uint32":
                    decoded_val = struct.unpack("!I", val_bytes)[0]
                elif field_type == "int32":
                    decoded_val = struct.unpack("!i", val_bytes)[0]
                elif field_type == "uint16":
                    decoded_val = struct.unpack("!H", val_bytes)[0]
                elif field_type == "uint8":
                    decoded_val = struct.unpack("!B", val_bytes)[0]
                elif field_type == "int64":
                    decoded_val = struct.unpack("!q", val_bytes)[0]
                
                print(f"{indent}Type {type_id:3d} [{coloured(field_name, Colours.YELLOW)}]: Length {val_len:3d} | Value: {decoded_val}")
        else:
            print(f"{indent}Type {type_id:3d} [Unknown]: Length {val_len:3d} | Value (hex): {val_bytes.hex()}")

def decode_tlv_file(bin_path):
    """Read a TLV file and decode it to stdout."""
    if not os.path.exists(bin_path):
        print(f"[-] Error: File not found: {bin_path}", file=sys.stderr)
        return
        
    with open(bin_path, "rb") as f:
        data = f.read()
        
    print(f"\n{coloured('[ TLV File Decoder ]', Colours.BOLD + Colours.CYAN)}")
    print(f"  File: {bin_path} ({len(data)} bytes)")
    print("=" * 60)
    decode_tlv_stream(data)
    print("=" * 60 + "\n")

def display_events(events, use_colour=True):
    """Print events in a clean text table."""
    headers = ["MAC Address", "Frame Type", "AP MAC", "Seq#", "RSSI", "Status", "DHCP Hostname", "IE Order", "Vendor IEs"]
    rows = []
    
    # Sort events by time
    sorted_events = sorted(events, key=lambda x: (x["frame_time_sec"], x["frame_time_nsec"]))
    
    for ev in sorted_events:
        fc = Colours.GREEN
        if ev["frame_name"] in ("AssocReq", "ReassocReq"):
            fc = Colours.YELLOW
        elif ev["frame_name"] in ("AssocResp", "ReassocResp"):
            fc = Colours.MAGENTA
        elif ev["frame_name"] == "Auth":
            fc = Colours.RED
        elif ev["frame_name"] == "ProbeResp":
            fc = Colours.CYAN
            
        rows.append([
            coloured(ev["mac_str"], Colours.BLUE, use_colour),
            coloured(ev["frame_name"], fc, use_colour),
            ev["ap_mac_str"],
            ev["seq_number"],
            ev["rssi"],
            ev["status_code"],
            coloured(ev["dhcp_hostname"] or "(none)", Colours.YELLOW, use_colour),
            ev["ie_order"][:20] + ("…" if len(ev["ie_order"]) > 20 else ""),
            ev.get("vendor_names", "None")
        ])
        
    print(render_table(headers, rows, use_colour=use_colour, title=" Extracted Client Events (stats_arg_t) "))

def export_csv(events, csv_path):
    """Export events to CSV."""
    if not events:
        return
    # Use keys from first record, excluding bytes elements for readability
    fieldnames = [k for k in events[0].keys() if k not in ("ie_data", "frame_name")]
    # Insert frame_name as the very first field
    fieldnames.insert(0, "frame_name")
    # Add hex version of ie_data
    fieldnames.append("ie_data_hex")
    
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for ev in events:
            row = {k: v for k, v in ev.items() if k in fieldnames}
            row["ie_data_hex"] = ev["ie_data"].hex()
            writer.writerow(row)
            
    print(f"[+] CSV exported → {csv_path}")

def export_json(events, json_path):
    """Export events to JSON."""
    serializable_events = []
    for ev in events:
        row = ev.copy()
        row["ie_data"] = ev["ie_data"].hex()  # convert bytes to hex string
        serializable_events.append(row)
        
    with open(json_path, "w") as f:
        json.dump(serializable_events, f, indent=2)
        
    print(f"[+] JSON exported → {json_path}")

def main():
    parser = argparse.ArgumentParser(description="Extract Client IEs and DHCP fingerprint into C-compatible struct data")
    parser.add_argument("pcap", nargs="?", help="Path to input PCAP / PCAPNG file")
    
    # Output file paths
    parser.add_argument("--json", metavar="FILE", help="Path to save JSON output")
    parser.add_argument("--csv", metavar="FILE", help="Path to save CSV output")
    parser.add_argument("--bin", metavar="FILE", help="Path to save packed binary output")
    parser.add_argument("--tlv", metavar="FILE", help="Path to save TLV binary output")
    
    # Decode option
    parser.add_argument("--decode-tlv", metavar="FILE", help="Decode and print the contents of a parsed TLV file")
    
    # Structure configurations (matching C definition limits)
    parser.add_argument("--max-vendor", type=int, default=5, help="MAX_VENDOR_IES_FOR_FP limit (default: 5)")
    parser.add_argument("--max-ie-len", type=int, default=256, help="MAX_IE_DATA_LEN buffer size (default: 256)")
    parser.add_argument("--max-ie-order-len", type=int, default=64, help="MAX_IE_ORDER_LEN buffer size (default: 64)")
    parser.add_argument("--mac-len", type=int, default=18, help="sizeof(mac_addr_str_t) (default: 18)")
    parser.add_argument("--dev-stats-len", type=int, default=16, help="sizeof(dev_stats_t) (default: 16)")
    
    # Compilation properties
    parser.add_argument("--timespec-32", action="store_true", help="Use 32-bit (4-byte) timespec fields (default is 64-bit/8-byte)")
    parser.add_argument("--packed", action="store_true", help="Pack structure with 1-byte alignment (C packed attribute)")
    parser.add_argument("--no-colour", action="store_true", help="Disable colored console printouts")
    
    args = parser.parse_args()
    
    # Handle decode option
    if args.decode_tlv:
        # Check colors setting
        use_colour = not args.no_colour and sys.stdout.isatty() or not args.no_colour
        decode_tlv_file(args.decode_tlv)
        sys.exit(0)
        
    if not args.pcap:
        parser.error("the following arguments are required: pcap (unless --decode-tlv is specified)")
        sys.exit(1)
        
    if not SCAPY_OK:
        print("[-] Error: Scapy library not installed. Please run: pip3 install scapy", file=sys.stderr)
        sys.exit(1)
        
    if not os.path.isfile(args.pcap):
        print(f"[-] Error: PCAP file not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)
        
    # Process options
    timespec_64 = not args.timespec_32
    use_colour = not args.no_colour and sys.stdout.isatty() or not args.no_colour
    
    # Build structural format
    struct_fmt = get_struct_format(
        packed=args.packed,
        dev_stats_len=args.dev_stats_len,
        mac_len=args.mac_len,
        max_ie_data_len=args.max_ie_len,
        max_ie_order_len=args.max_ie_order_len,
        timespec_64=timespec_64
    )
    
    # Calculate struct size
    struct_size = struct.calcsize(struct_fmt)
    print(f"\n{coloured('[ PCAP Client Fingerprint Extractor ]', Colours.BOLD + Colours.CYAN, use_colour)}")
    print(f"  Target PCAP      : {args.pcap}")
    print(f"  Struct Packing   : {'Packed (1-byte alignment)' if args.packed else 'Native Alignment'}")
    print(f"  Struct Format    : {struct_fmt}")
    print(f"  Single Record Size: {struct_size} bytes")
    print(f"  Max Vendor IEs   : {args.max_vendor}")
    print()
    
    # Parse PCAP
    events = parse_pcap(args.pcap, max_vendor_ies=args.max_vendor)
    
    if not events:
        print("[-] No valid client management frames or events discovered.")
        sys.exit(0)
        
    print(f"\n[+] Successfully parsed {len(events)} client events.")
    
    # Show summary table
    display_events(events, use_colour=use_colour)
    
    # Save outputs
    pcap_stem = os.path.splitext(os.path.basename(args.pcap))[0]
    
    # If no specific output arguments are supplied, we default to only generating CSV.
    # If any specific output arguments are supplied, we only generate those that were requested.
    any_output_specified = any([args.json, args.csv, args.bin, args.tlv])
    
    if not any_output_specified:
        # Default behavior: generate only the CSV file
        csv_path = f"{pcap_stem}_client_events.csv"
        export_csv(events, csv_path)
    else:
        # Generate only specified formats
        if args.csv:
            export_csv(events, args.csv)
        if args.json:
            export_json(events, args.json)
        if args.bin:
            bin_data = serialize_bin(events, args, struct_fmt)
            with open(args.bin, "wb") as f:
                f.write(bin_data)
            print(f"[+] Binary struct array exported → {args.bin} ({len(events)} records, {len(bin_data)} bytes)")
        if args.tlv:
            tlv_data = serialize_tlv(events)
            with open(args.tlv, "wb") as f:
                f.write(tlv_data)
            print(f"[+] TLV binary stream exported   → {args.tlv} ({len(events)} records, {len(tlv_data)} bytes)")
    print()

if __name__ == "__main__":
    main()
