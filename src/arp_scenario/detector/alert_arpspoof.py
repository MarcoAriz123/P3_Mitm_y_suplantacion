"""
alert_arpspoof.py
Detector de envenenamiento ARP basado en firmas.
Firmas implementadas:
 1) ARP reply no solicitada (sin ARP request previa al mismo psrc/pdst).
 2) Cambio de asociación IP -> MAC en la tabla aprendida.
 3) Ráfaga (>= N respuestas ARP en T segundos) para una misma IP.
 4) Discordancia entre la MAC Ethernet origen y la MAC declarada en ARP.
"""
from scapy.all import sniff, ARP, Ether
from collections import defaultdict, deque
from datetime import datetime
import sys

IFACE = "eth0"
BURST_WINDOW = 5
BURST_THRESHOLD = 4

ip_to_mac = {}
pending_requests = {}
arp_reply_history = defaultdict(lambda: deque())
already_alerted = set()


def ts():
    return datetime.now().strftime("%H:%M:%S")


def alert_arpspoof(pkt):
    if not pkt.haslayer(ARP):
        return

    arp = pkt[ARP]
    eth = pkt.getlayer(Ether)

    if arp.op == 1:
        pending_requests[(arp.pdst, arp.psrc)] = datetime.now()
        return

    if arp.op == 2:
        psrc = arp.psrc
        hwsrc = arp.hwsrc.lower()
        eth_src = eth.src.lower() if eth else hwsrc

        key = (psrc, arp.pdst)
        if key not in pending_requests:
            print(f"[{ts()}] [FIRMA-1] ARP reply NO solicitada de {psrc} ({hwsrc}) -> {arp.pdst}")
        else:
            pending_requests.pop(key, None)

        if psrc in ip_to_mac:
            if ip_to_mac[psrc] != hwsrc:
                print(f"[{ts()}] [FIRMA-2] ¡¡¡ POSIBLE ARP SPOOFING !!!")
                print(f"          IP {psrc} cambió de MAC {ip_to_mac[psrc]} -> {hwsrc}")
                already_alerted.add(psrc)
        else:
            ip_to_mac[psrc] = hwsrc
            print(f"[{ts()}] [INFO]    Aprendida asociación {psrc} -> {hwsrc}")

        now = datetime.now().timestamp()
        history = arp_reply_history[psrc]
        history.append(now)
        while history and history[0] < now - BURST_WINDOW:
            history.popleft()

        if len(history) >= BURST_THRESHOLD and (psrc + ":burst") not in already_alerted:
            print(f"[{ts()}] [FIRMA-3] Ráfaga ARP: {len(history)} replies de {psrc} en {BURST_WINDOW}s")
            already_alerted.add(psrc + ":burst")

        if eth_src != hwsrc:
            print(f"[{ts()}] [FIRMA-4] Discordancia Ethernet.src ({eth_src}) vs ARP.hwsrc ({hwsrc})")


def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else IFACE
    print(f"[*] Iniciando monitorización ARP en {iface}")
    print(f"[*] Ventana de ráfaga: {BURST_WINDOW}s | Umbral: {BURST_THRESHOLD}")
    print("-" * 70)
    sniff(iface=iface, prn=alert_arpspoof, filter="arp", store=0)


if __name__ == "__main__":
    main()
