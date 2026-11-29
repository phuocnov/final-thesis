#!/usr/bin/env bash
# Build the live-detector image and deploy it into the minikube cluster, then tail its logs.
# The detector captures its own pcaps, extracts Argus flows, and scores them with the baked-in model
# (ai-model/model.pt). See docs/build_dataset/live-detection.md and detector-deployment.yaml.
#
# Prereqs:
#   - model.pt present (./two_view_hetero_gat.py ... --save model.pt)
#   - flowtools:local built (docker build -f Dockerfile.flowtools -t flowtools:local .)
#   - minikube running with the Online Boutique + Istio workload
#
# Usage:
#   ./08_deploy_detector.sh            # build, load, apply, follow logs
#   ./08_deploy_detector.sh down       # remove the detector Deployment
#   ./08_deploy_detector.sh logs       # follow the detector logs
#   ./08_deploy_detector.sh alerts     # dump the in-pod alerts.csv
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NS=kube-system
IMG=detector:local
SEL=app=gat-detector

pod() { kubectl -n "$NS" get pod -l "$SEL" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null; }

down() { kubectl -n "$NS" delete -f "$HERE/detector-deployment.yaml" --ignore-not-found; }

logs() {
    local p; p="$(pod)"; [[ -n "$p" ]] || { echo "no detector pod running" >&2; exit 1; }
    kubectl -n "$NS" logs -f "$p" -c detector
}

alerts() {
    local p; p="$(pod)"; [[ -n "$p" ]] || { echo "no detector pod running" >&2; exit 1; }
    kubectl -n "$NS" exec "$p" -c detector -- sh -c 'cat /alerts/alerts.csv 2>/dev/null || echo "no alerts yet"'
}

up() {
    [[ -f "$HERE/model.pt" ]] || { echo "ERROR: $HERE/model.pt missing. Train+save first:" >&2
        echo "  ./.venv/bin/python two_view_hetero_gat.py ... --views both --save model.pt" >&2; exit 1; }
    docker image inspect flowtools:local >/dev/null 2>&1 || {
        echo "building flowtools:local (base image) ..."; docker build -f "$HERE/Dockerfile.flowtools" -t flowtools:local "$HERE"; }

    echo "==> building $IMG"
    docker build -f "$HERE/Dockerfile.detector" -t "$IMG" "$HERE"

    echo "==> loading $IMG into minikube"
    minikube image load "$IMG"

    echo "==> applying detector deployment"
    kubectl apply -f "$HERE/detector-deployment.yaml"
    kubectl -n "$NS" rollout status deploy/gat-detector --timeout=180s

    echo "==> detector is up. Launch an attack in another terminal to see detections"
    echo "    (any single attack from docs/build_dataset/attack-types.md against the gateway/a pod)."
    echo "==> following logs (Ctrl-C to stop; detector keeps running):"
    logs
}

case "${1:-up}" in
    up|"") up ;;
    down)  down ;;
    logs)  logs ;;
    alerts) alerts ;;
    *) echo "usage: $0 {up|down|logs|alerts}" >&2; exit 2 ;;
esac
