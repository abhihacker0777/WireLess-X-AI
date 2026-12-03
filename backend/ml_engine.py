from collections import OrderedDict, defaultdict, deque
import math
from typing import Dict, List, Optional, Set

import networkx as nx
import numpy as np
from pyod.models.ecod import ECOD
from sklearn.cluster import DBSCAN

from ledger import is_randomized_mac


class MLThreatDetector:
    """
    Adaptive RF anomaly scorer trained exclusively on real observed telemetry.
    Uses PyOD ECOD once >= 16 real observations are collected (no synthetic baseline).
    """

    def __init__(self, window_size: int = 200, min_samples: int = 16):
        min_s = max(2, int(min_samples))
        win_s = max(min_s, int(window_size))
        self._window: deque[list[float]] = deque(maxlen=win_s)
        self._min_samples = min_s
        self._obs_count = 0
        self._ecod: ECOD | None = None

    def observe_and_score(self, rssi: float, congestion: int, unknown_flag: int, dist: float) -> int:
        try:
            vec = [float(rssi), float(congestion), float(unknown_flag), float(dist)]
        except (TypeError, ValueError):
            return 0
        if not all(math.isfinite(v) for v in vec):
            return 0
        self._window.append(vec)
        self._obs_count += 1

        if len(self._window) < self._min_samples:
            return 0

        if self._obs_count == self._min_samples or self._obs_count % 4 == 0:
            model = ECOD(contamination=0.15)
            model.fit(np.array(self._window, dtype=float))
            self._ecod = model

        if self._ecod is None:
            return 0

        sample = np.array([vec], dtype=float)
        pred = int(self._ecod.predict(sample)[0])
        prob = float(self._ecod.predict_proba(sample)[0][1])
        if not math.isfinite(prob):
            return 0
        ml_risk = int(np.clip(prob * 100, 0, 100))
        return max(ml_risk, 68) if pred == 1 else ml_risk


class RssiTrendTracker:
    """Tracks recent RSSI samples per MAC to detect approaching vs. departing devices."""

    def __init__(self, history_len: int = 5, max_macs: int = 2048):
        self._history_len = max(2, int(history_len))
        self._max_macs = max(64, int(max_macs))
        self._history: OrderedDict[str, deque[float]] = OrderedDict()

    def update(self, mac: str, rssi: float) -> str:
        try:
            val = float(rssi)
        except (TypeError, ValueError):
            return "Stable"
        if not math.isfinite(val):
            return "Stable"
        if mac in self._history:
            self._history.move_to_end(mac)
        else:
            if len(self._history) >= self._max_macs:
                self._history.popitem(last=False)
            self._history[mac] = deque(maxlen=self._history_len)
        hist = self._history[mac]
        hist.append(val)
        if len(hist) < 2:
            return "Stable"
        # Compare newest sample against average of earlier samples to reduce single-sample noise
        earlier_avg = sum(list(hist)[:-1]) / (len(hist) - 1)
        delta = hist[-1] - earlier_avg
        if delta >= 4.0:
            return "Approaching"
        if delta <= -4.0:
            return "Moving Away"
        return "Stable"


def cluster_randomized_macs(devices: List[dict]) -> Dict[str, int]:
    """Use normalized DBSCAN over [RSSI, distance] for IEEE locally-administered randomized MACs."""
    private_devs = [d for d in devices if is_randomized_mac(str(d.get("mac", "")))]
    valid_coords: List[List[float]] = []
    for d in private_devs:
        try:
            rssi_val = float(d.get("rssi", float("nan")))
            dist_val = float(d.get("distance", float("nan")))
            if math.isfinite(rssi_val) and math.isfinite(dist_val):
                valid_coords.append([rssi_val / 10.0, dist_val / 2.0])
        except (TypeError, ValueError):
            continue
    if len(valid_coords) < 2:
        return {"private_mac_count": len(private_devs), "estimated_physical_clusters": len(valid_coords)}

    # Normalize by RF domain scales (10 dBm RSSI ~ 1 unit, 2m distance ~ 1 unit)
    coords = np.array(valid_coords, dtype=float)
    labels = DBSCAN(eps=0.5, min_samples=1).fit_predict(coords)
    unique_clusters = len(set(labels))
    return {
        "private_mac_count": len(private_devs),
        "estimated_physical_clusters": unique_clusters,
    }


def _add_device_to_graph(
    g: nx.Graph,
    dev: dict,
    ssid_groups: Dict[str, List[dict]],
    assoc: Dict[str, str],
) -> None:
    mac = dev.get("mac")
    if not mac or not isinstance(mac, str):
        return
    proto = str(dev.get("protocol") or "Unknown")
    name = str(dev.get("name") or "")
    sec = str(dev.get("security") or "Unknown")
    g.add_node(
        mac,
        protocol=proto,
        trust=str(dev.get("trust") or "UNKNOWN"),
        distance=dev.get("distance", 0.0),
    )
    if proto == "Wi-Fi" and name and name != "<Hidden>" and not sec.startswith("Client Probe"):
        ssid_node = f"SSID:{name}"
        g.add_node(ssid_node, kind="ssid")
        g.add_edge(mac, ssid_node, rssi=dev.get("rssi", -70.0))
        ssid_groups[name].append(dev)
    ap_mac = assoc.get(mac)
    if ap_mac and isinstance(ap_mac, str):
        g.add_edge(mac, ap_mac, relation="associated")


def _detect_evil_twins(ssid_groups: Dict[str, List[dict]], allow: Set[str]) -> List[dict]:
    evil_twin_ssids: List[dict] = []
    for ssid, group in ssid_groups.items():
        if len(group) <= 1:
            continue
        if not any(d.get("mac") not in allow and d.get("trust") != "TRUSTED" for d in group):
            continue
        securities = {str(d.get("security") or "Unknown") for d in group}
        vendors = {str(d.get("vendor") or "Unknown") for d in group}
        if len(securities) > 1 or len(vendors) > 1:
            evil_twin_ssids.append({
                "ssid": ssid,
                "bssid_count": len(group),
                "securities": sorted(securities),
                "vendors": sorted(vendors),
            })
    return evil_twin_ssids


def build_threat_graph(
    devices: List[dict],
    allowlisted_macs: Optional[Set[str]] = None,
    associations: Optional[Dict[str, str]] = None,
) -> dict:
    """
    Model SSID <-> BSSID and Client <-> AP relationships with NetworkX.
    Uses mesh-safe Evil Twin detection: only flags multi-BSSID SSIDs if there is a
    security posture downgrade/mismatch or OUI vendor mismatch (and excludes allowlisted APs).
    """
    allow = allowlisted_macs or set()
    assoc = associations or {}
    g = nx.Graph()
    ssid_groups: Dict[str, List[dict]] = defaultdict(list)

    for dev in devices:
        _add_device_to_graph(g, dev, ssid_groups, assoc)

    evil_twin_ssids = _detect_evil_twins(ssid_groups, allow)

    return {
        "nodes": g.number_of_nodes(),
        "edges": g.number_of_edges(),
        "evil_twin_ssids": evil_twin_ssids,
        "associations_count": len(assoc),
    }
