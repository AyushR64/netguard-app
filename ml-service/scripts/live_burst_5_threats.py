import argparse
import time
from pathlib import Path
import pandas as pd
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, conf

CSV_PATH = Path.home() / "Downloads" / "real_all_9_attacks.csv"
TARGETS = ["Exploits", "Generic", "Backdoor", "Shellcode", "Worms"]


def find_iface(keyword: str):
    for iface in conf.ifaces.values():
        desc = f"{iface.name} {iface.description}".lower()
        if keyword.lower() in desc:
            return iface
    raise RuntimeError(f"No adapter matching '{keyword}'.")


def split_tcp_flags(mask: int, count: int) -> list[int]:
    m = int(mask) & 0x3F
    if count <= 1:
        return [m]
    fin_rst = m & 0x05
    syn = m & 0x02
    mid = (m & ~0x07) or 0x10
    if syn and fin_rst:
        first = syn | (m & 0x10)
        last = fin_rst | (m & 0x18)
        return [first, last] if count == 2 else [first] + [mid] * (count - 2) + [last]
    if fin_rst:
        return [mid] * (count - 1) + [m]
    return [m] * count


def build_ip_sizes(count: int, total_bytes: int, hdr_len: int, shortest: int, longest: int) -> list[int]:
    if count <= 0:
        return []
    target = max(count * hdr_len, min(count * 1500, int(total_bytes)))
    if count == 1:
        return [target]
    lo = max(hdr_len, min(1500, int(shortest) if shortest > 0 else target // count))
    hi = max(lo, min(1500, int(longest) if longest > 0 else target // count))
    if count == 2:
        p1 = max(hdr_len, min(1500, lo))
        p2 = max(hdr_len, min(1500, target - p1))
        return [p1, p2]
    if lo + hi + (count - 2) * hdr_len <= target <= lo + hi + (count - 2) * 1500:
        rem = target - lo - hi
        base, extra = divmod(rem, count - 2)
        mids = [base + (1 if i < extra else 0) for i in range(count - 2)]
        return [lo] + mids + [hi]
    base, extra = divmod(target, count)
    return [base + (1 if i < extra else 0) for i in range(count)]


def make_l4(proto: int, sport: int, dport: int, flags: int, payload_len: int):
    payload = Raw(b"A" * max(0, min(payload_len, 1460)))
    if proto == 6:
        return TCP(sport=sport, dport=dport, flags=flags) / payload
    if proto == 17:
        return UDP(sport=sport, dport=dport) / payload
    if proto == 1:
        return ICMP() / payload
    return payload


def replay_flow(sock, row, src_ip: str, dst_ip: str, max_dur_sec: float) -> None:
    proto = int(row["PROTOCOL"])
    sport = max(1, min(int(row["L4_SRC_PORT"]), 65535))
    dport = max(1, min(int(row["L4_DST_PORT"]), 65535))
    in_pkts = max(1, min(int(row["IN_PKTS"]), 30))
    out_pkts = max(0, min(int(row["OUT_PKTS"]), 30))
    hdr_len = 40 if proto == 6 else 28

    shortest = int(row.get("SHORTEST_FLOW_PKT", 0) or 0)
    longest = int(row.get("LONGEST_FLOW_PKT", 0) or 0)
    in_bytes = int(row.get("IN_BYTES", 0) or 0)
    out_bytes = int(row.get("OUT_BYTES", 0) or 0)

    c_flags = split_tcp_flags(int(row.get("CLIENT_TCP_FLAGS", 0) or 0), in_pkts)
    s_flags = split_tcp_flags(int(row.get("SERVER_TCP_FLAGS", 0) or 0), max(out_pkts, 1))
    in_ip_sizes = build_ip_sizes(in_pkts, in_bytes, hdr_len, shortest, longest)
    out_ip_sizes = build_ip_sizes(out_pkts, out_bytes, hdr_len, shortest, longest)

    eth_fwd = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    eth_rev = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")

    dur_sec = min(max(float(row.get("FLOW_DURATION_MILLISECONDS", 0) or 0) / 1000.0, 0.0), max_dur_sec)
    events = []
    for i in range(in_pkts):
        t = (dur_sec * i / max(in_pkts - 1, 1)) if in_pkts > 1 else 0.0
        pkt = eth_fwd / IP(src=src_ip, dst=dst_ip, proto=proto) / make_l4(
            proto, sport, dport, c_flags[i], in_ip_sizes[i] - hdr_len
        )
        events.append((t, 0, pkt))
    for i in range(out_pkts):
        t = (dur_sec * i / max(out_pkts - 1, 1)) if out_pkts > 1 else min(0.0005, dur_sec)
        pkt = eth_rev / IP(src=dst_ip, dst=src_ip, proto=proto) / make_l4(
            proto, dport, sport, s_flags[i], out_ip_sizes[i] - hdr_len
        )
        events.append((t, 1, pkt))

    events.sort(key=lambda x: (x[0], x[1]))
    start = time.perf_counter()
    for offset, _, pkt in events:
        wait = (start + offset) - time.perf_counter()
        if wait > 0.0005:
            time.sleep(wait)
        sock.send(pkt)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default="WSL")
    parser.add_argument("--per-class", type=int, default=20, help="Flows to send per threat (e.g. 20, 50, 100)")
    parser.add_argument("--delay", type=float, default=0.05, help="Seconds between flows")
    parser.add_argument("--max-dur", type=float, default=0.25, help="Cap per-flow replay duration in seconds")
    parser.add_argument("--only", default="", help="Optional single threat name")
    args = parser.parse_args()

    df = pd.read_csv(CSV_PATH)
    df["Attack"] = df["Attack"].astype(str).str.strip()
    iface = find_iface(args.iface)

    chosen = TARGETS
    if args.only:
        lookup = {t.lower(): t for t in TARGETS}
        chosen = [lookup[args.only.strip().lower()]]

    pools = {}
    for cls in chosen:
        sub = df[df["Attack"] == cls]
        compact = sub[
            ((sub["IN_PKTS"] + sub["OUT_PKTS"]) <= 30)
            & (sub["LONGEST_FLOW_PKT"] <= 1500)
            & (sub["FLOW_DURATION_MILLISECONDS"] <= 1500)
        ]
        pools[cls] = (compact if len(compact) > 0 else sub).reset_index(drop=True)

    total_flows = args.per_class * len(chosen)
    print(f"Injecting {total_flows} live flows ({args.per_class}/class) on: {iface.name}")
    print("Subnets: .1.=Exploits | .2.=Generic | .3.=Backdoor | .4.=Shellcode | .5.=Worms\n")

    sock = conf.L2socket(iface=iface)
    sent = 0
    try:
        # Interleave all 5 threats so the dashboard receives a mixed high-volume stream
        for i in range(args.per_class):
            for cls in chosen:
                subnet = TARGETS.index(cls) + 1
                pool = pools[cls]
                row = pool.iloc[i % len(pool)]
                host = (i % 240) + 10
                src_ip = f"10.99.{subnet}.{host}"
                dst_ip = f"10.99.{subnet + 10}.{host}"
                replay_flow(sock, row, src_ip, dst_ip, args.max_dur)
                sent += 1
                if args.delay > 0:
                    time.sleep(args.delay)
            if (i + 1) % 5 == 0 or (i + 1) == args.per_class:
                print(f"Progress: {sent}/{total_flows} flows sent...")

        print("\nWaiting 6s and sending flush trigger...")
        time.sleep(6.0)
        flush_pkt = (
            Ether(src="02:00:00:00:00:ff", dst="02:00:00:00:00:fe")
            / IP(src="10.99.0.254", dst="10.99.1.254")
            / UDP(sport=55555, dport=55555)
            / Raw(b"flush")
        )
        sock.send(flush_pkt)
    finally:
        sock.close()

    print(f"Done. {sent} flows injected.")


if __name__ == "__main__":
    main()
