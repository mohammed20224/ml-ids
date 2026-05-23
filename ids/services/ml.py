"""
ML Prediction Service
Handles model loading, feature scaling, and attack prediction
"""

import os
import pickle
import random

import joblib
import numpy as np
from django.conf import settings


class Predictor:
    """ML Model Predictor for IDS"""

    def __init__(self):
        self._model = None
        self._scaler = None
        self._encoder = None
        self._metadata = None
        self._use_model = False
        self._load_model()

    def _load_model(self):
        """Load trained model, scaler, and encoder"""
        model_path = settings.ML_MODEL_PATH

        try:
            # Load main model
            if os.path.exists(model_path):
                self._model = joblib.load(model_path)
                self._use_model = True
            else:
                self._use_model = False
                return

            # Load scaler if exists
            scaler_path = os.path.join(os.path.dirname(model_path), "scaler.pkl")
            if os.path.exists(scaler_path):
                self._scaler = joblib.load(scaler_path)

            # Load encoder if exists
            encoder_path = os.path.join(os.path.dirname(model_path), "encoder.pkl")
            if os.path.exists(encoder_path):
                self._encoder = joblib.load(encoder_path)

            # Load metadata
            metadata_path = os.path.join(os.path.dirname(model_path), "metadata.pkl")
            if os.path.exists(metadata_path):
                with open(metadata_path, "rb") as f:
                    self._metadata = pickle.load(f)

        except Exception as e:
            self._use_model = False
            self._model = None

    def predict(self, features):
        """
        Predict attack type and confidence
        Returns: (label, confidence, severity)
        """
        if self._use_model and self._model is not None:
            return self._predict_with_model(features)
        else:
            return self._heuristic_predict(features)

    def _predict_with_model(self, features):
        """Use trained ML model for prediction"""
        try:
            # Prepare feature vector
            vector = self._prepare_features(features)

            # Apply scaling if available
            if self._scaler is not None:
                vector = self._scaler.transform([vector])
            else:
                vector = np.array([vector])

            # Get prediction
            prediction = self._model.predict(vector)[0]
            proba = self._model.predict_proba(vector)[0]

            # Get confidence
            confidence = float(np.max(proba))

            # Decode label if encoder exists
            if self._encoder is not None:
                label = self._encoder.inverse_transform([prediction])[0]
            else:
                label = str(prediction)

            # Map to simplified labels
            label_mapped = self._map_label(str(label).lower())

            # Determine severity
            severity = self._get_severity(label_mapped, confidence)

            return label_mapped, confidence, severity

        except Exception:
            return self._heuristic_predict(features)

    def _prepare_features(self, features):
        """Prepare feature vector from raw features"""
        return [
            features.get("length", 0),
            features.get("src_port", 0),
            features.get("dst_port", 0),
            features.get("rate", 0.0),
        ]

    def _map_label(self, label):
        """Map model output to attack types"""
        label_lower = label.lower()

        attack_keywords = {
            "ddos": "DDoS",
            "dos": "DDoS",
            "port": "PortScan",
            "scan": "PortScan",
            "brute": "BruteForce",
            "bruteforce": "BruteForce",
            "web": "WebAttack",
            "infiltration": "Infiltration",
            "botnet": "Botnet",
            "malware": "Malware",
            "attack": "Suspicious",
            "suspicious": "Suspicious",
        }

        for keyword, attack_type in attack_keywords.items():
            if keyword in label_lower:
                return attack_type

        if "normal" in label_lower or "benign" in label_lower:
            return "Normal"

        return "Suspicious"

    def _get_severity(self, label, confidence):
        """Determine severity level based on prediction"""
        if label == "Normal":
            return "Low"
        elif label == "DDoS" or label == "Infiltration":
            return "Critical" if confidence > 0.8 else "High"
        elif label in ["PortScan", "BruteForce", "Malware", "Botnet"]:
            return "High" if confidence > 0.7 else "Medium"
        else:
            return "Medium" if confidence > 0.6 else "Low"

    def _heuristic_predict(self, features):
        """Fallback heuristic prediction"""
        length = features.get("length", 0)
        dst_port = features.get("dst_port", 0)
        rate = features.get("rate", 0.0)
        src_port = features.get("src_port", 0)

        score = random.random() * 0.3  # Base randomness

        # Port-based scoring
        if dst_port in {22, 23, 3389, 445, 139, 135}:  # RDP, SSH, SMB
            score += 0.25
        if src_port < 1024:  # Privileged port
            score += 0.15

        # Packet size scoring
        if length > 1400:
            score += 0.2
        elif length < 60:
            score += 0.15

        # Rate scoring
        if rate > 150:
            score += 0.3
        elif rate > 100:
            score += 0.15

        score = min(score, 0.99)

        # Classify
        if score >= 0.75:
            return "Malware", score, "Critical"
        elif score >= 0.60:
            return "PortScan", score, "High"
        elif score >= 0.45:
            return "Suspicious", score, "Medium"
        else:
            return "Normal", max(score, 0.05), "Low"

    def is_model_loaded(self):
        """Check if model is loaded"""
        return self._use_model and self._model is not None
