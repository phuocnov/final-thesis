#!/usr/bin/env python3
"""Live windowed attack detector for the two-view GAT.

Watches a directory of rotating pcaps (written by tcpdump on the node/bridge), turns each COMPLETED
pcap into Argus flow records, and scores them with a checkpoint from `two_view_hetero_gat.py --save`.
Alerts go to stdout and are appended to a CSV. This is the in-cluster detector's main loop (Stage 3);
`detector-deployment.yaml` runs it beside a tcpdump sidecar.

Flow extraction runs Argus two ways:
  --argus native  : call argus/racluster/ra directly (they are installed in the detector image)
  --argus docker  : run them via the flowtools:local image (for testing on a host without Argus)

Design notes:
- A pcap is "complete" once tcpdump has rotated past it: we only process files whose mtime is older
  than --grace seconds, and we never process the same filename twice.
- Each tick scores ONE graph built from all newly-completed pcaps in that tick (bridge + eth0 together).
- Live flows are unlabeled; we report alert counts/rates, not accuracy. Demo by launching a known attack.
"""
import argparse
import csv
import glob
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from two_view_hetero_gat import load_checkpoint, score_netflows   # noqa: E402

# Must match 04_pcap_to_flows.sh exactly (column order the featuriser was fit on).
RA_FIELDS = ('stime,dur,proto,saddr,sport,daddr,dport,state,spkts,dpkts,sbytes,dbytes,sttl,dttl,'
             'swin,dwin,sload,dload,sloss,dloss,smeansz,dmeansz,sjit,djit,tcprtt,synack,ackdat')
KEEP_PROTO = {'tcp', 'udp', 'icmp', 'igmp', 'ipv6-icmp', 'ipnip', 'ip'}   # drop arp/mgmt chatter
_RA_CMD = ("argus -r /in/'{b}' -w /tmp/o.argus >/dev/null 2>&1 && "
           "racluster -r /tmp/o.argus -w /tmp/c.argus >/dev/null 2>&1 && "
           "ra -r /tmp/c.argus -n -u -L-1 -c , -s " + RA_FIELDS + " 2>/dev/null")


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def extract_rows(pcap, mode, image):
    """pcap -> list of raw Argus CSV rows (header stripped), or [] on failure."""
    d, b = os.path.dirname(os.path.abspath(pcap)), os.path.basename(pcap)
    if mode == 'docker':
        r = _run(['docker', 'run', '--rm', '-v', f'{d}:/in:ro', image, _RA_CMD.format(b=b)])
        out = r.stdout
    else:  # native: argus tools live in this image; mount point /in == the pcap's dir
        with tempfile.TemporaryDirectory() as tmp:
            script = _RA_CMD.format(b=b).replace('/in/', f'{d}/').replace('/tmp/', f'{tmp}/')
            r = _run(['bash', '-lc', script])
            out = r.stdout
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.lower().startswith(('stime', 'starttime')):
            continue
        rows.append(line)
    return rows


def _keep(row):
    """Mirror 04_pcap_to_flows.sh: keep only real-IP flows, drop mgmt/non-IP records."""
    f = row.split(',')
    if len(f) < 8:
        return False
    proto, saddr = f[2].strip().lower(), f[3].strip()
    return proto in KEEP_PROTO and saddr not in ('', '0')


def score_pcaps(ckpt, pcaps, mode, image, device, threshold):
    """Extract + score a batch of pcaps -> (scored DataFrame or None, n_flows)."""
    rows = []
    for p in pcaps:
        rows.extend(r for r in extract_rows(p, mode, image) if _keep(r))
    if not rows:
        return None, 0
    with tempfile.NamedTemporaryFile('w', suffix='.csv', delete=False) as tf:
        tf.write(RA_FIELDS + '\n')
        tf.write('\n'.join(rows) + '\n')
        path = tf.name
    try:
        df = score_netflows(ckpt, path, device=device, threshold=threshold)
    finally:
        os.unlink(path)
    return df, len(df)


def ready_pcaps(pcap_dir, grace, processed):
    """New pcaps that tcpdump has finished writing (mtime older than `grace` s) and we haven't scored."""
    now = time.time()
    out = []
    for p in sorted(glob.glob(os.path.join(pcap_dir, '*.pcap'))):
        name = os.path.basename(p)
        if name in processed:
            continue
        try:
            if now - os.path.getmtime(p) >= grace:
                out.append(p)
        except OSError:
            pass
    return out


def emit(df, alerts_csv, top):
    alerts = df[df['is_alert']]
    rate = len(alerts) / max(len(df), 1)
    ts = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(f'[{ts}] {len(df):,} flows | {len(alerts):,} alerts ({rate:.1%})', flush=True)
    if len(alerts):
        cols = [c for c in ('saddr', 'daddr', 'dport', 'proto', 'state', 'p_attack') if c in alerts.columns]
        for r in alerts.sort_values('p_attack', ascending=False).head(top)[cols].itertuples(index=False):
            vals = '  '.join(f'{v}' for v in r)
            print(f'    ALERT {vals}', flush=True)
    if alerts_csv and len(alerts):
        cols = [c for c in ('stime', 'saddr', 'daddr', 'dport', 'proto', 'state', 'p_attack', 'pred',
                            'beta_l34', 'beta_l7') if c in alerts.columns]
        new = not os.path.exists(alerts_csv) or os.path.getsize(alerts_csv) == 0
        os.makedirs(os.path.dirname(alerts_csv) or '.', exist_ok=True)
        with open(alerts_csv, 'a', newline='') as f:
            w = csv.writer(f)
            if new:
                w.writerow(['detected_at'] + cols)
            for r in alerts[cols].itertuples(index=False):
                w.writerow([time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())] + list(r))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--checkpoint', default=os.environ.get('CHECKPOINT', 'model.pt'))
    ap.add_argument('--pcap-dir', default=os.environ.get('PCAP_DIR', '/cap'))
    ap.add_argument('--alerts', default=os.environ.get('ALERTS', '/alerts/alerts.csv'),
                    help='append detected flows here ("" to disable the CSV)')
    ap.add_argument('--interval', type=float, default=float(os.environ.get('INTERVAL', '15')),
                    help='seconds between scans of the pcap dir')
    ap.add_argument('--grace', type=float, default=float(os.environ.get('GRACE', '10')),
                    help='a pcap is scored only once its mtime is this many seconds old (rotation done)')
    ap.add_argument('--threshold', type=float, help='override the checkpoint threshold')
    ap.add_argument('--device', default=os.environ.get('DEVICE', 'cpu'), choices=['cpu', 'cuda'])
    ap.add_argument('--argus', default=os.environ.get('ARGUS_MODE', 'native'), choices=['native', 'docker'])
    ap.add_argument('--argus-image', default=os.environ.get('FLOWTOOLS_IMG', 'flowtools:local'))
    ap.add_argument('--top', type=int, default=5, help='top alerts to print per tick')
    ap.add_argument('--delete-processed', action='store_true',
                    default=os.environ.get('DELETE_PROCESSED', '') not in ('', '0', 'false'),
                    help='unlink each pcap after scoring it (bounds the shared capture volume in-cluster)')
    ap.add_argument('--once', action='store_true', help='process the current backlog once and exit (testing)')
    a = ap.parse_args()

    assert os.path.exists(a.checkpoint), f'no checkpoint: {a.checkpoint}'
    ckpt = load_checkpoint(a.checkpoint, device=a.device)
    thr = float(a.threshold if a.threshold is not None else ckpt['threshold'])
    alerts_csv = a.alerts or None
    print(f'live detector: views={ckpt["views"]} | threshold {thr:.3f} | watching {a.pcap_dir} '
          f'| argus={a.argus} | alerts -> {alerts_csv or "(stdout only)"}', flush=True)

    processed = set()
    # On a fresh start, skip the existing backlog in continuous mode (only score NEW windows);
    # in --once mode we intentionally process whatever is already there.
    if not a.once:
        for p in glob.glob(os.path.join(a.pcap_dir, '*.pcap')):
            processed.add(os.path.basename(p))

    while True:
        batch = ready_pcaps(a.pcap_dir, a.grace, processed)
        if batch:
            for p in batch:
                processed.add(os.path.basename(p))
            df, n = score_pcaps(ckpt, batch, a.argus, a.argus_image, a.device, a.threshold)
            if df is not None:
                emit(df, alerts_csv, a.top)
            else:
                print(f'[{time.strftime("%H:%M:%SZ", time.gmtime())}] {len(batch)} pcap(s), 0 usable flows',
                      flush=True)
            if a.delete_processed:
                for p in batch:
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
        if a.once:
            break
        time.sleep(a.interval)


if __name__ == '__main__':
    main()
