"""Quick test script to collect TOR consensus and verify IP extraction."""
from pathlib import Path
import sys
sys.path.insert(0, '.')

from backend.app.pipelines.tor_consensus_pipeline import collect_latest_consensus

print("Collecting TOR consensus data...")
df, meta = collect_latest_consensus(output_dir=Path('data/tor_consensus'))

print(f"\n✓ Collected {len(df)} relays")
print(f"\nSample IP addresses:")
print(df[['nickname', 'ip_address', 'orport']].head(10))

print(f"\nIP address statistics:")
print(f"  Non-empty IPs: {(df['ip_address'] != '').sum()}")
print(f"  Empty IPs: {(df['ip_address'] == '').sum()}")
print(f"  Total rows: {len(df)}")

print(f"\nSample non-empty IPs:")
non_empty_ips = df[df['ip_address'] != ''][['nickname', 'ip_address', 'orport']].head(10)
print(non_empty_ips)

print(f"\nMeta information:")
print(f"  Source URL: {meta.get('source_url', 'N/A')}")
print(f"  CSV Path: {meta.get('csv_path', 'N/A')}")

