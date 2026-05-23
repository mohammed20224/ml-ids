"""
Complete ML Model Training Script for IDS
Trains on CICIDS2017 and NSL-KDD datasets
Supports: Random Forest, SVM, MLP
Includes: SMOTE, Class Weighting, Feature Normalization
"""

import os
import pickle
import sys
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.svm import SVC
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline as ImbPipeline

warnings.filterwarnings("ignore")


class MLModelTrainer:
    def __init__(self, data_path, model_type="random_forest", use_smote=True):
        self.data_path = data_path
        self.model_type = model_type
        self.use_smote = use_smote
        self.model = None
        self.scaler = None
        self.encoder = None
        self.feature_columns = []

    def load_data(self):
        """Load and preprocess data from CSV"""
        print(f"[*] Loading data from {self.data_path}...")
        
        try:
            df = pd.read_csv(self.data_path, nrows=100000)  # Limit for performance
        except Exception as e:
            print(f"[!] Error loading CSV: {e}")
            return None

        print(f"[+] Loaded {len(df)} samples")
        print(f"[+] Columns: {list(df.columns)}")

        # Auto-detect label column
        label_col = None
        for col in ["Label", "label", "Class", "class", "Attack", "attack"]:
            if col in df.columns:
                label_col = col
                break

        if label_col is None:
            print("[!] Could not find label column")
            return None

        # Drop rows with missing values
        df = df.dropna()

        # Select numeric columns only
        numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        if label_col in numeric_cols:
            numeric_cols.remove(label_col)

        print(f"[+] Using {len(numeric_cols)} numeric features")

        X = df[numeric_cols].values.astype(np.float32)
        y = df[label_col].values

        # Encode labels if they are strings
        if y.dtype == "object":
            le = LabelEncoder()
            y = le.fit_transform(y)
            self.encoder = le
            print(f"[+] Label classes: {le.classes_}")
        else:
            print(f"[+] Label classes: {np.unique(y)}")

        self.feature_columns = numeric_cols

        return X, y

    def build_model(self):
        """Build ML model based on type"""
        print(f"\n[*] Building {self.model_type} model...")

        if self.model_type == "random_forest":
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                min_samples_split=5,
                min_samples_leaf=2,
                n_jobs=-1,
                random_state=42,
                class_weight="balanced",
            )
        elif self.model_type == "svm":
            self.model = SVC(
                kernel="rbf",
                C=1.0,
                gamma="scale",
                probability=True,
                class_weight="balanced",
                random_state=42,
            )
        elif self.model_type == "mlp":
            self.model = MLPClassifier(
                hidden_layer_sizes=(128, 64),
                max_iter=500,
                early_stopping=True,
                random_state=42,
            )
        else:
            print(f"[!] Unknown model type: {self.model_type}")
            return False

        return True

    def train(self, X, y):
        """Train the model with optional SMOTE balancing"""
        print("[*] Splitting data (80/20)...")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        print(f"[+] Training samples: {len(X_train)}")
        print(f"[+] Test samples: {len(X_test)}")

        # Normalize features
        print("[*] Normalizing features...")
        self.scaler = StandardScaler()
        X_train = self.scaler.fit_transform(X_train)
        X_test = self.scaler.transform(X_test)

        # Apply SMOTE if enabled
        if self.use_smote:
            print("[*] Applying SMOTE balancing...")
            smote = SMOTE(k_neighbors=5, random_state=42)
            X_train, y_train = smote.fit_resample(X_train, y_train)
            print(f"[+] After SMOTE: {len(X_train)} samples")

        # Train model
        print(f"[*] Training {self.model_type}...")
        self.model.fit(X_train, y_train)

        # Evaluate
        print("\n[*] Evaluating model...")
        y_pred = self.model.predict(X_test)
        y_proba = self.model.predict_proba(X_test)

        accuracy = (y_pred == y_test).mean()
        print(f"[+] Accuracy: {accuracy:.4f}")

        if len(np.unique(y_test)) > 1:
            try:
                auc = roc_auc_score(y_test, y_proba[:, 1] if y_proba.shape[1] == 2 else y_proba.max(axis=1))
                print(f"[+] ROC-AUC: {auc:.4f}")
            except:
                pass

        print("\n[+] Classification Report:")
        print(classification_report(y_test, y_pred, zero_division=0))

        print("\n[+] Confusion Matrix:")
        print(confusion_matrix(y_test, y_pred))

        return True

    def save_model(self, output_dir="ml"):
        """Save model, scaler, and encoder"""
        os.makedirs(output_dir, exist_ok=True)

        model_path = os.path.join(output_dir, "model.pkl")
        scaler_path = os.path.join(output_dir, "scaler.pkl")
        encoder_path = os.path.join(output_dir, "encoder.pkl")

        print(f"\n[*] Saving model to {model_path}...")
        joblib.dump(self.model, model_path)

        if self.scaler:
            joblib.dump(self.scaler, scaler_path)

        if self.encoder:
            joblib.dump(self.encoder, encoder_path)

        # Save metadata
        metadata = {
            "model_type": self.model_type,
            "feature_columns": self.feature_columns,
            "feature_count": len(self.feature_columns),
            "use_smote": self.use_smote,
        }
        with open(os.path.join(output_dir, "metadata.pkl"), "wb") as f:
            pickle.dump(metadata, f)

        print(f"[+] Model saved successfully!")
        print(f"[+] Files created:")
        print(f"    - {model_path}")
        print(f"    - {scaler_path}")
        print(f"    - {encoder_path}")
        print(f"    - {os.path.join(output_dir, 'metadata.pkl')}")

        return True

    def run(self):
        """Run complete training pipeline"""
        X, y = self.load_data()
        if X is None:
            return False

        if not self.build_model():
            return False

        if not self.train(X, y):
            return False

        if not self.save_model():
            return False

        return True


def main():
    """Main training script"""
    print("=" * 60)
    print("IDS ML MODEL TRAINING")
    print("=" * 60)

    # Check for data
    data_paths = [
        "data/CICIDS2017_train.csv",
        "data/CICIDS2017.csv",
        "../MachineLearningCSV/Monday-WorkingHours.pcap_ISCX.csv",
        "Monday-WorkingHours.pcap_ISCX.csv",
    ]

    data_path = None
    for path in data_paths:
        if os.path.exists(path):
            data_path = path
            break

    if data_path is None:
        print("[!] Dataset not found. Paths checked:")
        for path in data_paths:
            print(f"    - {path}")
        print("\n[*] Please provide a CSV dataset and try again")
        print("[*] Supported formats:")
        print("    - CICIDS2017 CSV")
        print("    - NSL-KDD CSV")
        return

    # Train Random Forest model
    trainer = MLModelTrainer(
        data_path,
        model_type="random_forest",
        use_smote=True
    )

    if trainer.run():
        print("\n[+] Training completed successfully!")
    else:
        print("\n[!] Training failed!")


if __name__ == "__main__":
    main()
