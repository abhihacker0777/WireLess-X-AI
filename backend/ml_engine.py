from collections import defaultdict, deque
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
        self._window: deque[list[float]] = deque(maxlen=window_size)
        self._min_samples = min_samples
        self._ecod: ECOD | None = None

    def observe_and_score(self, rssi: float, congestion: int, unknown_flag: int, dist: float) -> int:
        vec = [float(rssi), float(congestion), float(unknown_flag), float(dist)]
        self._window.append(vec)

        if len(self._window) < self._min_samples:
            return 0

        if len(self._window) == self._min_samples or len(self._window) % 4 == 0:
            model = ECOD(contamination=0.15)
            model.fit(np.array(self._window, dtype=float))
            self._ecod = model

        if self._ecod is None:
            return 0

        sample = np.array([vec], dtype=float)
        pred = int(self._ecod.predict(sample)[0])
        prob = float(self._ecod.predict_proba(sample)[0][1])
        ml_risk = int(np.clip(prob * 100, 0, 100))
        return max(ml_risk, 68) if pred == 1 else ml_risk


class RssiTrendTracker:
    """Tracks recent RSSI samples per MAC to detect approaching vs. departing devices."""

    def __init__(self, history_len: int = 5):
        self._history: Dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=history_len))

    def update(self, mac: str, rssi: float) -> str:
        hist = self._history[mac]
        hist.append(rssi)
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
    private_devs = [d for d in devices if is_randomized_mac(d.get("mac", ""))]
    if len(private_devs) < 2:
        return {"private_mac_count": len(private_devs), "estimated_physical_clusters": len(private_devs)}

    # Normalize by RF domain scales (10 dBm RSSI ~ 1 unit, 2m distance ~ 1 unit)
    coords = np.array([[float(d["rssi"]) / 10.0, float(d["distance"]) / 2.0] for d in private_devs], dtype=float)
    labels = DBSCAN(eps=0.5, min_samples=1).fit_predict(coords)
    unique_clusters = len(set(labels))
    return {
        "private_mac_count": len(private_devs),
        "estimated_physical_clusters": unique_clusters,
    }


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
        mac = dev["mac"]
        g.add_node(mac, protocol=dev["protocol"], trust=dev["trust"], distance=dev["distance"])
        if dev["protocol"] == "Wi-Fi" and dev.get("name") and dev["name"] != "<Hidden>":
            ssid_node = f"SSID:{dev['name']}"
            g.add_node(ssid_node, kind="ssid")
            g.add_edge(mac, ssid_node, rssi=dev["rssi"])
            ssid_groups[dev["name"]].append(dev)
        if mac in assoc:
            ap_mac = assoc[mac]
            g.add_edge(mac, ap_mac, relation="associated")

    evil_twin_ssids: List[dict] = []
    for ssid, group in ssid_groups.items():
        if len(group) <= 1:
            continue
        non_trusted = [d for d in group if d["mac"] not in allow and d.get("trust") != "TRUSTED"]
        if not non_trusted:
            continue
        securities = {d.get("security", "Unknown") for d in group}
        vendors = {d.get("vendor", "Unknown") for d in group}
        if len(securities) > 1 or len(vendors) > 1:
            evil_twin_ssids.append({
                "ssid": ssid,
                "bssid_count": len(group),
                "securities": sorted(securities),
                "vendors": sorted(vendors),
            })

    return {
        "nodes": g.number_of_nodes(),
        "edges": g.number_of_edges(),
        "evil_twin_ssids": evil_twin_ssids,
        "associations_count": len(assoc),
    }
