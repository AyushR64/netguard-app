import argparse
import time
from collections import defaultdict
from pathlib import Path
import pandas as pd
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, conf, sendp

DATASET_CSV = Path("data/raw/NF-UNSW-NB15-v3.csv")
ATTACK_CLASSES = [
    "Fuzzers",
    "Analysis",
    "Backdoor",
    "DoS",
    "Exploits",
    "Generic",
    "Reconnaissance",
    "Shellcode",
    "Worms",
]
NEEDED_COLS = [
    "Attack", "PROTOCOL", "L4_SRC_PORT", "L4_DST_PORT",
    "IN_BYTES", "OUT_BYTES", "IN_PKTS", "OUT_PKTS",
    "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS",
    "SRC_TO_DST_IAT_AVG", "DST_TO_SRC_IAT_AVG",
    "LONGEST_FLOW_PKT", "SHORTEST_FLOW_PKT",
]


def find_iface(keyword: str):
    for iface in conf.ifaces.values():
        desc = f"{iface.name} {iface.description}".lower()
        if keyword.lower() in desc:
            return iface
    raise RuntimeError(
        f"No adapter matching '{keyword}'. Available: "
        + ", ".join(i.description for i in conf.ifaces.values())
    )


def sample_flows(per_class: int) -> dict[str, pd.DataFrame]:
    collected = defaultdict(list)
    counts = defaultdict(int)
    for chunk in pd.read_csv(DATASET_CSV, usecols=NEEDED_COLS, chunksize=200_000, low_memory=False):
        chunk["Attack"] = chunk["Attack"].astype(str).str.strip()
        for cls, grp in chunk.groupby("Attack"):
            if cls not in ATTACK_CLASSES:
                continue
            need = per_class - counts[cls]
            if need <= 0:
                continue
            # Prefer compact flows (<= 40 packets) so live replay finishes fast
            compact = grp[(grp["IN_PKTS"] + grp["OUT_PKTS"]) <= 40]
            pool = compact if len(compact) >= need else grp
            take = pool.sample(n=min(len(pool), need), random_state=42)
            collected[cls].append(take)
            counts[cls] += len(take)
        if all(counts[c] >= per_class for c in ATTACK_CLASSES):
            break
    return {c: pd.concat(parts, ignore_index=True) for c, parts in collected.items() if parts}


def build_l4(proto: int, sport: int, dport: int, flags: int, payload_len: int):
    payload = Raw(b"X" * max(0, min(payload_len, 1400)))
    if proto == 6:
        return TCP(sport=sport, dport=dport, flags=flags & 0x3F) / payload
    if proto == 17:
        return UDP(sport=sport, dport=dport) / payload
    if proto == 1:
        return ICMP() / payload
    return payload


def replay_flow(row, src_ip: str, dst_ip: str, iface) -> None:
    proto = int(row["PROTOCOL"])
    sport = max(1, min(int(row["L4_SRC_PORT"]), 65535))
    dport = max(1, min(int(row["L4_DST_PORT"]), 65535))
    in_pkts = max(1, min(int(row["IN_PKTS"]), 25))
    out_pkts = max(0, min(int(row["OUT_PKTS"]), 25))
    hdr_len = 40 if proto == 6 else (28 if proto == 17 else 20)

    in_payload = max(0, int(row["IN_BYTES"] // in_pkts) - hdr_len)
    out_payload = max(0, int(row["OUT_BYTES"] // max(out_pkts, 1)) - hdr_len) if out_pkts else 0
    c_flags = int(row["CLIENT_TCP_FLAGS"])
    s_flags = int(row["SERVER_TCP_FLAGS"])
    iat_sec = min(max(float(row["SRC_TO_DST_IAT_AVG"]) / 1000.0, 0.001), 0.03)

    eth_fwd = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    eth_rev = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")

    total_steps = max(in_pkts, out_pkts)
    for step in range(total_steps):
        if step < in_pkts:
            pkt = eth_fwd / IP(src=src_ip, dst=dst_ip, proto=proto) / build_l4(
                proto, sport, dport, c_flags, in_payload
            )
            sendp(pkt, iface=iface, verbose=False)
        if step < out_pkts:
            pkt = eth_rev / IP(src=dst_ip, dst=src_ip, proto=proto) / build_l4(
                proto, dport, sport, s_flags, out_payload
            )
            sendp(pkt, iface=iface, verbose=False)
        time.sleep(iat_sec)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default="WSL", help="Substring of Windows adapter name (e.g. WSL or Wi-Fi)")
    parser.add_argument("--per-class", type=int, default=5, help="Flows to replay per attack category")
    args = parser.parse_args()

    iface = find_iface(args.iface)
    print(f"Injecting live packets on adapter: {iface.description}")
    samples = sample_flows(args.per_class)

    for idx, cls in enumerate(ATTACK_CLASSES, start=1):
        df_cls = samples.get(cls)
        if df_cls is None or df_cls.empty:
            print(f"[{idx}/9] {cls}: no rows found")
            continue
        # Distinct source IP per attack class so you can trace each class easily in the UI
        src_ip = f"10.99.0.{idx}"
        dst_ip = "10.99.1.10"
        print(f"[{idx}/9] Sending live {cls} flows ({len(df_cls)} flows from {src_ip})...")
        for _, row in df_cls.iterrows():
            replay_flow(row, src_ip, dst_ip, iface)
        time.sleep(2.0)

    print("\nAll 9 attack categories sent live. Wait 6-10s for NFStream to flush the final rows.")


if __name__ == "__main__":
    main()