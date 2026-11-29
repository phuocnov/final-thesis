#!/usr/bin/env python3
"""Offline inference for the two-view GAT attack detector.

Score a netflows.csv (from 04_pcap_to_flows.sh) with a checkpoint saved by
`two_view_hetero_gat.py --save model.pt`. No retraining, no training data, no Istio logs: the service
dependency graph is frozen inside the checkpoint and the L7 view is rebuilt from the flows' dst ports.

    .venv/bin/python predict.py --checkpoint model.pt --netflows live.csv [--out alerts.csv]

If the netflows file carries real labels (e.g. a captured test session), a ground-truth check is printed
so you can confirm the served model matches its training-time test numbers. Live flows are unlabeled and
that section is simply skipped.
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd

# reuse the exact featuriser + model used in training (same directory)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from two_view_hetero_gat import load_checkpoint, score_netflows   # noqa: E402

ALERT_COLS = ['stime', 'saddr', 'daddr', 'dport', 'proto', 'state', 'p_attack', 'pred',
              'beta_l34', 'beta_l7']


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--checkpoint', required=True, help='model.pt from two_view_hetero_gat.py --save')
    ap.add_argument('--netflows', required=True, help='netflows.csv to score')
    ap.add_argument('--out', metavar='FILE', help='write flagged flows (one row each) to this CSV')
    ap.add_argument('--all', action='store_true', help='with --out, write ALL flows, not only the alerts')
    ap.add_argument('--threshold', type=float, help='override the saved decision threshold')
    ap.add_argument('--device', default='cpu', choices=['cpu', 'cuda'], help='inference device (default cpu)')
    ap.add_argument('--top', type=int, default=10, help='how many top alerts to print (default 10)')
    a = ap.parse_args()

    assert os.path.exists(a.checkpoint), f'no checkpoint: {a.checkpoint}'
    assert os.path.exists(a.netflows), f'no netflows: {a.netflows}'

    ckpt = load_checkpoint(a.checkpoint, device=a.device)
    thr = float(a.threshold if a.threshold is not None else ckpt['threshold'])
    print(f'checkpoint: views={ckpt["views"]} | classes={ckpt["n_cls"]} | best seed {ckpt.get("best_seed")} '
          f'| val score {ckpt.get("val_score", float("nan")):.4f} | threshold {thr:.3f}')

    df = score_netflows(ckpt, a.netflows, device=a.device, threshold=a.threshold)
    n = len(df)
    alerts = df[df['is_alert']]
    print(f'\nscored {n:,} flows -> {len(alerts):,} alerts ({len(alerts) / max(n, 1):.1%}) at threshold {thr:.3f}')

    # top alerts by confidence
    if len(alerts):
        cols = [c for c in ('saddr', 'daddr', 'dport', 'proto', 'state', 'p_attack', 'beta_l7') if c in alerts.columns]
        top = alerts.sort_values('p_attack', ascending=False).head(a.top)[cols]
        print(f'\ntop {len(top)} alerts by p_attack:')
        with pd.option_context('display.max_rows', None, 'display.width', 200):
            print(top.to_string(index=False))

    # ground-truth check -- only if the file actually carried attack labels
    if 'label' in df.columns:
        lab = df['label'].astype(str).str.lower()
        if lab.ne('normal').any():
            y = (lab != 'normal').to_numpy()
            a_ = df['is_alert'].to_numpy()
            tp, fp = int((y & a_).sum()), int((~y & a_).sum())
            fn, tn = int((y & ~a_).sum()), int((~y & ~a_).sum())
            rec = tp / max(tp + fn, 1); fpr = fp / max(fp + tn, 1)
            prec = tp / max(tp + fp, 1); f1 = 2 * prec * rec / max(prec + rec, 1e-12)
            print(f'\nground-truth check (file has labels):')
            print(f'  recall {rec:.3f} | precision {prec:.3f} | F1 {f1:.3f} | false-positive rate {fpr:.3f}')
            det = df.assign(alert=df['is_alert']).groupby('label')['alert'].mean().sort_values(ascending=False)
            print('  per-class detection (alert rate):')
            for l, v in det.items():
                tag = 'false-alarm' if str(l).lower() == 'normal' else 'detected'
                print(f'    {l:<18} {v:.3f}  ({tag}, n={int((df["label"] == l).sum())})')

    if a.out:
        rows = df if a.all else alerts
        cols = [c for c in ALERT_COLS if c in rows.columns]
        rows[cols].to_csv(a.out, index=False)
        print(f'\nwrote {len(rows):,} rows -> {a.out}')


if __name__ == '__main__':
    main()
