# ============================================================
# RouteSense Feature Extractor
# ============================================================

import sys
from pathlib import Path

# Add the ML directory to Python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ml"))

from feature_schema import compute_features, FEATURE_NAMES


class FeatureExtractor:

    def extract(
        self,
        total_packets,
        total_bytes,
        duration_us,
    ):

        # ----------------------------------------------------
        # Use the exact feature calculation used during
        # model training.
        # ----------------------------------------------------

        features = compute_features(
            [total_packets],
            [total_bytes],
            [duration_us],
        )

        # ----------------------------------------------------
        # Convert DataFrame to NumPy array.
        #
        # The order is guaranteed by FEATURE_NAMES.
        # ----------------------------------------------------

        X = features[FEATURE_NAMES].to_numpy(
            dtype=float
        )

        return features, X
