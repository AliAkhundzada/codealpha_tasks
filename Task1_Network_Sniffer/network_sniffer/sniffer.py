"""
Network Sniffer — Complete Project
===================================
Captures raw IP packets and displays:
  - Source / Destination IP
  - Protocol (TCP / UDP / ICMP)
  - TTL
  - Ports + service names
  - TCP flags
  - ICMP type
  - Payload (decoded where readable)

All packets are also saved to capture.log

Platform : Windows (uses AF_INET raw socket)
Run with  : python sniffer.py              (Administrator PowerShell)
Stop with : Ctrl+C
Filter    : python sniffer.py --proto icmp
            python sniffer.py --proto tcp
            python sniffer.py --proto udp
            python sniffer.py --ip 142.250.202.46
"""

import socket
import struct
import textwrap
import sys
import os
from datetime import datetime

# ─────────────────────────────────────────────
# PORT → SERVICE NAME MAP
# ─────────────────────────────────────────────
PORT_NAMES = {
    20:   'FTP-data',
    21:   'FTP',
    22:   'SSH',
    23:   'Telnet',
    25:   'SMTP',
    53:   'DNS',
    67:   'DHCP',
    68:   'DHCP',
    80:   'HTTP',
    110:  'POP3',
    123:  'NTP',
    143:  'IMAP',
    161:  'SNMP',
    194:  'IRC',
    443:  'HTTPS',
    445:  'SMB',
    465:  'SMTPS',
    500:  'IKE/VPN',
    587:  'SMTP',
    993:  'IMAPS',
    995:  'POP3S',
    1194: 'OpenVPN',
    1900: 'SSDP',
    3306: 'MySQL',
    3389: 'RDP',
    5353: 'mDNS',
    5355: 'LLMNR',
    8080: 'HTTP-alt',
    8443: 'HTTPS-alt',
}

def port_label(port):
    """Return 'PORT(SERVICE)' if known, else just 'PORT'."""
    name = PORT_NAMES.get(port)
    return f"{port}({name})" if name else str(port)


# ─────────────────────────────────────────────
# PARSERS
# ─────────────────────────────────────────────
def parse_ipv4(raw_data):
    """
    Parse IPv4 header (first 20 bytes).

    Header layout:
      Byte 0      : version (upper 4 bits) + IHL (lower 4 bits)
      Bytes 1-7   : DSCP, length, ID, flags — skipped with 8x
      Byte 8      : TTL
      Byte 9      : Protocol (1=ICMP, 6=TCP, 17=UDP)
      Bytes 10-11 : Checksum — skipped with 2x
      Bytes 12-15 : Source IP (4 raw bytes)
      Bytes 16-19 : Destination IP (4 raw bytes)

    IHL (Internet Header Length) tells us where the header ends.
    It counts 32-bit words, so we multiply by 4 to get bytes.
    Payload starts after the header (which can be > 20 bytes if options present).
    """
    ihl = (raw_data[0] & 0xF) * 4
    ttl, proto, src, dst = struct.unpack('! 8x B B 2x 4s 4s', raw_data[:20])
    return {
        'ttl':     ttl,
        'proto':   proto,
        'src_ip':  socket.inet_ntoa(src),
        'dst_ip':  socket.inet_ntoa(dst),
        'payload': raw_data[ihl:]
    }


def parse_tcp(data):
    """
    Parse TCP header.

    Layout (first 14 bytes we care about):
      Bytes 0-1   : Source port
      Bytes 2-3   : Destination port
      Bytes 4-7   : Sequence number
      Bytes 8-11  : Acknowledgment number
      Bytes 12-13 : Data offset (upper 4 bits) + reserved + flags (lower 9 bits)

    Data offset × 4 = where the actual payload starts (TCP header has options too).

    Flags are individual bits inside the last byte:
      Bit 5 = URG, Bit 4 = ACK, Bit 3 = PSH
      Bit 2 = RST, Bit 1 = SYN, Bit 0 = FIN
    """
    src_port, dst_port, seq, ack, offset_flags = struct.unpack('! H H L L H', data[:14])
    offset = (offset_flags >> 12) * 4

    flags = []
    if (offset_flags & 2)  >> 1: flags.append('SYN')
    if (offset_flags & 16) >> 4: flags.append('ACK')
    if  offset_flags & 1:        flags.append('FIN')
    if (offset_flags & 4)  >> 2: flags.append('RST')
    if (offset_flags & 8)  >> 3: flags.append('PSH')
    if (offset_flags & 32) >> 5: flags.append('URG')

    return {
        'src_port': src_port,
        'dst_port': dst_port,
        'seq':      seq,
        'ack':      ack,
        'flags':    flags,
        'payload':  data[offset:]
    }


def parse_udp(data):
    """
    Parse UDP header (always exactly 8 bytes — no options, no flags).

      Bytes 0-1 : Source port
      Bytes 2-3 : Destination port
      Bytes 4-5 : Length (header + payload)
      Bytes 6-7 : Checksum (skipped with 2x)
    """
    src_port, dst_port, length = struct.unpack('! H H 2x H', data[:8])
    return {
        'src_port': src_port,
        'dst_port': dst_port,
        'length':   length,
        'payload':  data[8:]
    }


def parse_icmp(data):
    """
    Parse ICMP header (first 4 bytes).

      Byte 0   : Type  (8 = echo request / ping out, 0 = echo reply / ping back)
      Byte 1   : Code  (subtype — usually 0 for ping)
      Bytes 2-3: Checksum

    Payload after byte 4 is the ping data (Windows fills it with 'abcdef...').
    """
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    return {
        'type':     icmp_type,
        'code':     code,
        'checksum': checksum,
        'payload':  data[4:]
    }


# ─────────────────────────────────────────────
# PAYLOAD DISPLAY
# ─────────────────────────────────────────────
def format_payload(data, max_bytes=80):
    """
    Decode and display payload bytes as readable text.

    Steps:
      1. Slice to max_bytes — no need to show the whole packet
      2. Decode as UTF-8, replacing unreadable bytes with '?'
      3. Collapse whitespace so output stays on clean lines
      4. Wrap at 70 chars so nothing runs off screen
    """
    if not data:
        return None

    snippet = data[:max_bytes]

    try:
        text = snippet.decode('utf-8', errors='replace')
    except Exception:
        text = repr(snippet)

    # Collapse control characters into spaces
    text = text.replace('\n', ' ').replace('\r', ' ').replace('\t', ' ')
    text = ' '.join(text.split())   # collapse multiple spaces

    if not text or text.isspace():
        return None

    return textwrap.wrap(text, width=70)


# ─────────────────────────────────────────────
# LOGGING
# ─────────────────────────────────────────────
def log_packet(logfile, timestamp, ip, proto_name, extra):
    """Write one line per packet to the log file."""
    line = f"[{timestamp}] {proto_name} | {ip['src_ip']} → {ip['dst_ip']} | TTL={ip['ttl']}"
    if extra:
        line += f" | {extra}"
    logfile.write(line + "\n")
    logfile.flush()   # write immediately, don't buffer


# ─────────────────────────────────────────────
# DISPLAY
# ─────────────────────────────────────────────
SEP = "-" * 62

ICMP_TYPES = {
    0:  "Echo Reply (ping response)",
    3:  "Destination Unreachable",
    5:  "Redirect",
    8:  "Echo Request (ping sent)",
    11: "Time Exceeded (TTL expired)",
    30: "Traceroute",
}

PROTO_MAP = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}


def print_packet(count, timestamp, ip, filter_proto, filter_ip):
    """
    Print one packet to the screen.
    Returns a string summary for the log file, or None if filtered out.
    """
    proto_name = PROTO_MAP.get(ip['proto'], f"OTHER({ip['proto']})")

    # ── Apply filters ──────────────────────────────────────────
    if filter_proto and proto_name.lower() != filter_proto:
        return None
    if filter_ip and filter_ip not in (ip['src_ip'], ip['dst_ip']):
        return None

    # ── Header line ────────────────────────────────────────────
    print(f"\n[{timestamp}] Packet #{count}  {proto_name}  TTL={ip['ttl']}")
    print(f"  {ip['src_ip']}  →  {ip['dst_ip']}")

    log_extra = ""

    # ── Protocol detail ────────────────────────────────────────
    if ip['proto'] == 6:                        # TCP
        tcp       = parse_tcp(ip['payload'])
        flags_str = ' '.join(tcp['flags']) if tcp['flags'] else 'none'
        src_lbl   = port_label(tcp['src_port'])
        dst_lbl   = port_label(tcp['dst_port'])

        print(f"  Ports  : {src_lbl}  →  {dst_lbl}")
        print(f"  Flags  : {flags_str}")

        lines = format_payload(tcp['payload'])
        if lines:
            print("  Payload:")
            for line in lines:
                print(f"    {line}")

        log_extra = f"Ports={tcp['src_port']}→{tcp['dst_port']} Flags={flags_str}"

    elif ip['proto'] == 17:                     # UDP
        udp     = parse_udp(ip['payload'])
        src_lbl = port_label(udp['src_port'])
        dst_lbl = port_label(udp['dst_port'])

        print(f"  Ports  : {src_lbl}  →  {dst_lbl}")
        print(f"  Length : {udp['length']} bytes")

        lines = format_payload(udp['payload'])
        if lines:
            print("  Payload:")
            for line in lines:
                print(f"    {line}")

        log_extra = f"Ports={udp['src_port']}→{udp['dst_port']}"

    elif ip['proto'] == 1:                      # ICMP
        icmp    = parse_icmp(ip['payload'])
        meaning = ICMP_TYPES.get(icmp['type'], f"Type {icmp['type']}")

        print(f"  ICMP   : {meaning}  (code={icmp['code']})")

        lines = format_payload(icmp['payload'])
        if lines:
            print("  Payload:")
            for line in lines:
                print(f"    {line}")

        log_extra = f"ICMP-type={icmp['type']}"

    print(SEP)
    return log_extra


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main():
    # ── Parse optional command-line filters ───────────────────
    # Usage: python sniffer.py --proto tcp
    #        python sniffer.py --ip 8.8.8.8
    args        = sys.argv[1:]
    filter_proto = None
    filter_ip    = None

    i = 0
    while i < len(args):
        if args[i] == '--proto' and i + 1 < len(args):
            filter_proto = args[i + 1].lower()
            i += 2
        elif args[i] == '--ip' and i + 1 < len(args):
            filter_ip = args[i + 1]
            i += 2
        else:
            i += 1

    # ── Auto-detect your real Wi-Fi / Ethernet IP ─────────────
    # gethostbyname + gethostname often returns a VirtualBox IP.
    # This trick opens a UDP socket to a public IP (no data sent)
    # just to find which local IP the OS would route through.
    try:
        temp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        temp.connect(("8.8.8.8", 80))
        host = temp.getsockname()[0]
        temp.close()
    except Exception:
        host = "192.168.100.141"   # fallback — change if needed

    # ── Open raw socket ───────────────────────────────────────
    conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    conn.bind((host, 0))
    conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    # ── Open log file ─────────────────────────────────────────
    log_path = "capture.log"
    logfile  = open(log_path, 'a', encoding='utf-8')
    session_start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    logfile.write(f"\n{'='*62}\n")
    logfile.write(f"Session started: {session_start}  |  Interface: {host}\n")
    if filter_proto: logfile.write(f"Filter: proto={filter_proto}\n")
    if filter_ip:    logfile.write(f"Filter: ip={filter_ip}\n")
    logfile.write(f"{'='*62}\n")

    # ── Print header ──────────────────────────────────────────
    print(f"\n{'='*62}")
    print(f"  Network Sniffer")
    print(f"  Listening on : {host}")
    print(f"  Log file     : {os.path.abspath(log_path)}")
    if filter_proto: print(f"  Filter       : protocol = {filter_proto.upper()}")
    if filter_ip:    print(f"  Filter       : ip = {filter_ip}")
    print(f"  Press Ctrl+C to stop")
    print(f"{'='*62}")

    count       = 0   # total received (including filtered out)
    shown       = 0   # total displayed

    try:
        while True:
            raw_data, _ = conn.recvfrom(65536)
            count += 1

            try:
                ip        = parse_ipv4(raw_data)
                timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]  # HH:MM:SS.mmm
                log_extra = print_packet(shown + 1, timestamp, ip, filter_proto, filter_ip)

                if log_extra is not None:
                    shown += 1
                    proto_name = PROTO_MAP.get(ip['proto'], f"OTHER({ip['proto']})")
                    log_packet(logfile, timestamp, ip, proto_name, log_extra)

            except struct.error:
                # Packet was too short to parse — skip silently
                pass
            except Exception as e:
                print(f"  [parse error: {e}]")

    except KeyboardInterrupt:
        end_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        summary  = f"\n[*] Stopped at {end_time}"
        summary += f"\n[*] Packets received : {count}"
        summary += f"\n[*] Packets displayed: {shown}"
        summary += f"\n[*] Log saved to     : {os.path.abspath(log_path)}"
        print(summary)
        logfile.write(summary + "\n")

    finally:
        logfile.close()
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        conn.close()


if __name__ == "__main__":
    main()