# ============================================================
# RouteSense Configuration
# ============================================================

# ------------------------------------------------------------
# ML model paths
# ------------------------------------------------------------

from pathlib import Path

ML_MODELS_DIR = Path(__file__).resolve().parent.parent / "ml" / "models"

RF_MODEL_PATH = (
    str(ML_MODELS_DIR / "random_forest_v1.joblib")
)

IF_MODEL_PATH = (
    str(ML_MODELS_DIR / "isolation_forest_v1.joblib")
)


# ------------------------------------------------------------
# Monitoring configuration
# ------------------------------------------------------------

# Flow statistics polling interval in seconds
FLOW_STATS_INTERVAL = 2


# ------------------------------------------------------------
# ML configuration
# ------------------------------------------------------------

# Label used by Random Forest for normal traffic
BENIGN_LABEL = "BENIGN"
