"""Diagnose WPA2/WPA3 4-way handshake failures in an 802.11 capture."""
import argparse
import sys

from scapy.all import Dot11, EAPOL, rdpcap

# Key Information field bits
INSTALL, ACK, MIC, SECURE = 0x0040, 0x0080, 0x0100, 0x0200


def message_number(key_info):
    """Return 1-4 for a pairwise EAPOL-Key message, else None."""
    if not key_info & 0x0008:  # group-key handshake
        return None
    if key_info & ACK:
        return 3 if key_info & MIC and key_info & INSTALL else 1
    if key_info & MIC:
        return 4 if key_info & SECURE else 2
    return None


def extract(packets):
    """Map (ap, client) to the ordered list of handshake message numbers."""
    sessions = {}
    for pkt in packets:
        if not (pkt.haslayer(Dot11) and pkt.haslayer(EAPOL)):
            continue
        raw = bytes(pkt[EAPOL])
        if len(raw) < 7 or raw[1] != 3:  # type 3 = EAPOL-Key
            continue
        msg = message_number(int.from_bytes(raw[5:7], "big"))
        if msg is None:
            continue
        dot11 = pkt[Dot11]
        ap, client = (dot11.addr2, dot11.addr1) if msg in (1, 3) else (dot11.addr1, dot11.addr2)
        sessions.setdefault((ap, client), []).append(msg)
    return sessions


def diagnose(messages):
    seen = set(messages)
    if {1, 2, 3, 4} <= seen:
        return "OK: handshake completed"
    if 3 in seen and 4 not in seen:
        return "FAIL: M3 not acknowledged - check client key install and RF loss"
    if 2 in seen and 3 not in seen:
        return "FAIL: AP did not send M3 - likely wrong passphrase (MIC mismatch) or RSN IE mismatch"
    if 1 in seen and 2 not in seen:
        return "FAIL: client did not answer M1 - check signal strength and supplicant"
    return "INCOMPLETE: capture started mid-handshake"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap")
    args = parser.parse_args(argv)
    sessions = extract(rdpcap(args.pcap))
    if not sessions:
        print("No 4-way handshake frames found")
        return 1
    for (ap, client), msgs in sessions.items():
        path = " ".join(f"M{m}" for m in msgs)
        print(f"AP {ap}  client {client}  [{path}]  {diagnose(msgs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
