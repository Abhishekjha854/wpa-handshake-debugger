import sys
from pathlib import Path

import pytest
from scapy.all import Dot11, EAPOL, LLC, SNAP, Raw, RadioTap, wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import handshake  # noqa: E402

AP, STA = "02:00:00:00:00:01", "02:00:00:00:00:02"
KEY_INFO = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}


def frame(msg):
    from_ap = msg in (1, 3)
    body = b"\x02" + KEY_INFO[msg].to_bytes(2, "big") + b"\0" * 92
    return (RadioTap() / Dot11(type=2, subtype=0, FCfield="from_DS" if from_ap else "to_DS",
                               addr1=STA if from_ap else AP, addr2=AP if from_ap else STA, addr3=AP)
            / LLC() / SNAP() / EAPOL(version=2, type=3, len=len(body)) / Raw(body))


@pytest.mark.parametrize("msgs,prefix", [
    ([1, 2, 3, 4], "OK"),
    ([1, 1, 1], "FAIL: client did not answer"),
    ([1, 2, 1, 2], "FAIL: AP did not send M3"),
    ([1, 2, 3, 3], "FAIL: M3 not acknowledged"),
    ([4], "INCOMPLETE"),
])
def test_diagnosis_from_pcap(tmp_path, capsys, msgs, prefix):
    path = str(tmp_path / "t.pcap")
    wrpcap(path, [frame(m) for m in msgs])
    assert handshake.main([path]) == 0
    assert prefix in capsys.readouterr().out
