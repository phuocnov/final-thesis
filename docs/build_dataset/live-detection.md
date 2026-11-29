# Serving the two-view GAT as a live in-cluster detector

Companion to [`model-graph.md`](./model-graph.md) (what the model is) and
[`l3-capture.md`](./l3-capture.md) (where the L3/4 view comes from). This page covers turning the
**trained** model into a **running detector** that flags attacks on live cluster traffic.

## 1. What "live" needs — and what it doesn't

The served model is the `both` (two-view) model, but **at inference it does not read Istio logs.**
`two_view_hetero_gat.py` loads one `--graphml` for *every* split, so the L7 service-dependency graph is
**frozen from training** and saved inside the checkpoint. Live, the L7 view is rebuilt from the **flows'
destination ports** mapped onto that frozen graph (`l7_keys` → `cat_order` → `fs_edges`). So the only live
input is **packet capture → Argus → netflows**. No live log scraping, no Kubernetes `pods/log` RBAC.

Because a GAT scores a *graph*, detection is **windowed micro-batch**, not per-packet streaming: every
window (~60 s) of completed pcaps becomes one graph and one scoring pass.

## 2. Export the model (Stage 1)

```sh
cd ai-model
./.venv/bin/python two_view_hetero_gat.py \
    --netflows  session_train_*/dataset/netflows.csv \
    --graphml   session_train_*/dataset/observed_services.graphml \
    --val_netflows  session_val_*/dataset/netflows.csv \
    --test_netflows session_test_*/dataset/netflows.csv \
    --views both --seeds 0,1,2,3,4 --max_normal 150000 --save model.pt
```

`--save` keeps the seed with the best **validation** AUC (so a collapsed seed is never shipped) and writes
a self-contained `model.pt`: weights + featuriser (`mean/std/cat_levels/top_ports/cat_order/classes`) +
frozen service graph + the **val-tuned decision threshold** + config.

## 3. Offline check (Stage 2)

Confirm the exported model behaves like its training run, using the labeled test session:

```sh
./.venv/bin/python predict.py --checkpoint model.pt \
    --netflows session_test_*/dataset/netflows.csv --out alerts.csv
```

It prints per-class detection + recall/precision/F1/FPR (labels are used only for this check; live flows
are unlabeled). The F1 here should match the `both` test number from `06_build_and_compare.sh`. Tune the
operating point with `--threshold` (higher = fewer false alarms, lower recall).

## 4. Deploy the live detector (Stages 3–4)

```sh
./08_deploy_detector.sh          # build detector:local, load into minikube, apply, follow logs
./08_deploy_detector.sh alerts   # dump the in-pod alerts.csv
./08_deploy_detector.sh down     # remove it
```

One self-contained pod (`detector-deployment.yaml`, namespace `kube-system`, `hostNetwork`):

| Container | Does |
| --- | --- |
| `capture` | `tcpdump` on `bridge` + `eth0`, headers-only (`-s 128`), 60 s rotation → shared `/cap` volume (same filters as `capture-daemonset.yaml`) |
| `detector` | `live_detect.py`: every 15 s, take each **completed** pcap, run Argus natively, score with `model.pt`, print alerts to stdout and append to `/alerts/alerts.csv`, then delete the pcap |

It captures its own traffic, so it does **not** need the dataset `capture-daemonset` running (both at once
is harmless, just redundant). `model.pt` is baked into the image (`Dockerfile.detector`, built
`FROM flowtools:local` so Argus is present).

**Demo:** with the detector up, launch a known attack (`./05_run_attacks.sh` or a single scan) from another
terminal and watch it appear in the detector logs / `alerts.csv` within a window or two, while ambient
loadgenerator traffic stays mostly unflagged.

## 5. Knobs (env in `detector-deployment.yaml`, or flags to `live_detect.py`)

| Env / flag | Default | Meaning |
| --- | --- | --- |
| `INTERVAL` / `--interval` | 15 s | how often to scan `/cap` |
| `GRACE` / `--grace` | 70 s | a pcap is scored only once its mtime is this old (rotation finished) |
| `THRESHOLD` / `--threshold` | baked-in | override the decision cut (raise to cut false alarms) |
| `ARGUS_MODE` / `--argus` | `native` | `native` (in-image argus) or `docker` (flowtools image, for host testing) |
| `DELETE_PROCESSED` / `--delete-processed` | on | unlink each pcap after scoring (bounds the volume) |
| `--once` | — | process the current backlog once and exit (testing) |

## 6. Limits

- **Windowed latency:** detections lag by roughly one rotation window (~60–90 s); this is inherent to
  graph-level scoring, not a bug.
- **Unlabeled live traffic:** accuracy can't be measured live — validate offline (§3) and demo with a
  known attack.
- **False positives:** the recall-leaning default threshold (≈0.41) flags a non-trivial share of normal
  flows; raise `THRESHOLD` for a quieter detector. See the precision/recall trade-off in `model-graph.md`.
- **Alerts are ephemeral** (`emptyDir`); the durable record is the pod's stdout (`kubectl logs`). Swap in a
  `hostPath`/PVC for persistence if needed.
