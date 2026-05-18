"""
alert_dnssnooping.py
Detección por volumen (threshold) de consultas DNS a subdominios inexistentes.
Firma principal: ráfagas sostenidas de queries cuya respuesta es NXDOMAIN (rcode=3)
hacia subdominios distintos del mismo dominio padre  -> indicio de
Kaminsky / DNS Snooping / enumeración de infraestructura.
"""
from scapy.all import sniff, DNS, DNSQR, IP, UDP
from collections import defaultdict, deque
from datetime import datetime
import sys

IFACE = "eth0"
WINDOW = 10
QUERY_THRESHOLD = 15
NXDOMAIN_THRESHOLD = 8
UNIQUE_SUBS_THRESHOLD = 8

queries_by_src = defaultdict(lambda: deque())
nxdomain_by_dst = defaultdict(lambda: deque())
unique_subs_by_src = defaultdict(set)
alerted = set()


def ts():
    return datetime.now().strftime("%H:%M:%S")


def parent_domain(qname: str) -> str:
    qname = qname.rstrip(".")
    parts = qname.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return qname


def alert_dnssnooping(pkt):
    if not pkt.haslayer(DNS):
        return
    if not pkt.haslayer(IP):
        return

    dns = pkt[DNS]
    now = datetime.now().timestamp()

    if dns.qr == 0 and pkt.haslayer(DNSQR):
        src = pkt[IP].src
        qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")

        q = queries_by_src[src]
        q.append((now, qname))
        while q and q[0][0] < now - WINDOW:
            q.popleft()

        subs_in_window = {name for (t, name) in q if t >= now - WINDOW}
        unique_subs_by_src[src] = subs_in_window

        if len(q) >= QUERY_THRESHOLD and src not in alerted:
            print(f"[{ts()}] [FIRMA-VOL] Volumen sospechoso: {src} ha lanzado {len(q)} queries en {WINDOW}s")
            alerted.add(src)

        if len(subs_in_window) >= UNIQUE_SUBS_THRESHOLD and (src + ":subs") not in alerted:
            sample = list(subs_in_window)[:3]
            print(f"[{ts()}] [FIRMA-ENUM] {src} consultó {len(subs_in_window)} subdominios distintos. Ejemplos: {sample}")
            alerted.add(src + ":subs")

    elif dns.qr == 1:
        rcode = dns.rcode
        client_ip = pkt[IP].dst
        qname = ""
        if pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")

        if rcode == 3:
            q = nxdomain_by_dst[client_ip]
            q.append(now)
            while q and q[0] < now - WINDOW:
                q.popleft()

            if len(q) >= NXDOMAIN_THRESHOLD and (client_ip + ":nx") not in alerted:
                print(f"[{ts()}] [FIRMA-NX]  {client_ip} acumula {len(q)} NXDOMAIN en {WINDOW}s "
                      f"(últimos: {qname}) -> posible Kaminsky/DNS snooping sobre {parent_domain(qname)}")
                alerted.add(client_ip + ":nx")


def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else IFACE
    print(f"[*] Monitorizando DNS en {iface}")
    print(f"[*] Ventana={WINDOW}s | QUERY_TH={QUERY_THRESHOLD} | NX_TH={NXDOMAIN_THRESHOLD} | SUBS_TH={UNIQUE_SUBS_THRESHOLD}")
    print("-" * 70)
    sniff(iface=iface, prn=alert_dnssnooping, filter="udp port 53", store=0)


if __name__ == "__main__":
    main()
