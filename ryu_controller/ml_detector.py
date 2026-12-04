# ============================================================
# RouteSense ML Detector
# ============================================================

import joblib
import numbers

try:
    from .config import (
        RF_MODEL_PATH,
        IF_MODEL_PATH,
        BENIGN_LABEL,
    )
except ImportError:
    from config import (
        RF_MODEL_PATH,
        IF_MODEL_PATH,
        BENIGN_LABEL,
    )


class MLDetector:

    def __init__(self):

        # ----------------------------------------------------
        # Load Random Forest
        # ----------------------------------------------------

        rf_bundle = joblib.load(RF_MODEL_PATH)

        self.rf_model = rf_bundle["model"]
        self.rf_classes = rf_bundle["label_classes"]

        # ----------------------------------------------------
        # Load Isolation Forest
        # ----------------------------------------------------

        if_bundle = joblib.load(IF_MODEL_PATH)

        self.if_model = if_bundle["model"]
        self.if_threshold = float(if_bundle["threshold"])

    # ========================================================
    # Random Forest prediction
    # ========================================================

    def predict_random_forest(self, X):

        encoded_prediction = self.rf_model.predict(X)[0]

        # ----------------------------------------------------
        # Convert encoded numeric prediction to the original
        # class label.
        #
        # Example:
        #
        # 0  -> BENIGN
        # 1  -> Bot
        # 2  -> DDoS
        # ...
        #
        # numbers.Integral also handles NumPy integer types
        # such as numpy.int64.
        # ----------------------------------------------------

        if isinstance(encoded_prediction, numbers.Integral):

            class_index = int(encoded_prediction)

            prediction = self.rf_classes[class_index]

        else:

            prediction = encoded_prediction

        # ----------------------------------------------------
        # Prediction probabilities
        # ----------------------------------------------------

        probabilities = self.rf_model.predict_proba(X)[0]

        confidence = float(
            max(probabilities)
        )

        return prediction, confidence

    # ========================================================
    # Isolation Forest prediction
    # ========================================================

    def predict_anomaly(self, X):

        # Higher score = more unusual
        anomaly_score = float(
            -self.if_model.score_samples(X)[0]
        )

        is_anomaly = (
            anomaly_score >= self.if_threshold
        )

        return anomaly_score, is_anomaly

    # ========================================================
    # Combined detection
    # ========================================================

    def detect(self, X):

        # ----------------------------------------------------
        # Random Forest
        # ----------------------------------------------------

        rf_prediction, rf_confidence = (
            self.predict_random_forest(X)
        )

        # ----------------------------------------------------
        # Isolation Forest
        # ----------------------------------------------------

        anomaly_score, is_anomaly = (
            self.predict_anomaly(X)
        )

        # ----------------------------------------------------
        # Final detection decision
        # ----------------------------------------------------

        if is_anomaly:

            detection = "ANOMALY"

        elif rf_prediction != BENIGN_LABEL:

            detection = "ATTACK"

        else:

            detection = "BENIGN"

        return {
            "rf_prediction": rf_prediction,
            "rf_confidence": rf_confidence,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "detection": detection,
        }
