from pathlib import Path
import pandas as pd

candidates = [
    Path("data/raw/NF-UNSW-NB15-v3.csv"),
    Path.home() / "Downloads" / "NF-UNSW-NB15-v3.csv",
]
src = next((p for p in candidates if p.exists()), None)
if src is None:
    raise FileNotFoundError("NF-UNSW-NB15-v3.csv not found in data/raw/ or Downloads/")

wanted = {
    "IPV4_SRC_ADDR", "IPV4_DST_ADDR", "PROTOCOL", "L4_SRC_PORT", "L4_DST_PORT",
    "FLOW_DURATION_MILLISECONDS", "IN_BYTES", "OUT_BYTES", "IN_PKTS", "OUT_PKTS",
    "TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS",
    "SRC_TO_DST_IAT_AVG", "DST_TO_SRC_IAT_AVG",
    "LONGEST_FLOW_PKT", "SHORTEST_FLOW_PKT", "Label", "Attack",
}
classes = [
    "Benign", "Fuzzers", "Analysis", "Backdoor", "DoS",
    "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms",
]

parts, counts = [], {c: 0 for c in classes}
print(f"Reading real flows from: {src}")

for chunk in pd.read_csv(src, usecols=lambda c: c in wanted, chunksize=200_000, low_memory=False):
    chunk["Attack"] = chunk["Attack"].astype(str).str.strip()
    for c, grp in chunk.groupby("Attack"):
        if c in counts and counts[c] < 20:
            take = grp.sample(n=min(len(grp), 20 - counts[c]), random_state=42)
            parts.append(take)
            counts[c] += len(take)
    if all(v >= 20 for v in counts.values()):
        break

out = Path.home() / "Downloads" / "real_all_9_attacks.csv"
pd.concat(parts, ignore_index=True).to_csv(out, index=False)
print(f"Saved -> {out}")
print("Rows per class:", counts)
