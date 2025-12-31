from scapy.all import sniff, IP, TCP

_is_running = True
_ip_target  = '211.233.83.85'

def get_packets(timeout : float)  :
    pkts = sniff(
        filter=f"ip and host {_ip_target} and tcp",
        store=True,
        timeout=timeout,
        count=1
    )

    if not pkts:
        return ("", "", 0, 0, 0, "")

    p = pkts[0]
    if not (p.haslayer(IP) and p.haslayer(TCP)):
        return ("", "", 0, 0, 0, "")

    ip = p[IP]
    tcp = p[TCP]
    payload = bytes(tcp.payload)

    return (ip.src, ip.dst, int(tcp.sport), int(tcp.dport), int(tcp.flags), payload.hex())