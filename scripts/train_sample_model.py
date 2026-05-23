import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier


def main():
    rng = np.random.default_rng(42)
    X = rng.normal(size=(500, 4))
    y = rng.integers(0, 3, size=(500,))

    model = RandomForestClassifier(n_estimators=50, random_state=42)
    model.fit(X, y)

    joblib.dump(model, "ml/model.pkl")
    print("Saved sample model to ml/model.pkl")


if __name__ == "__main__":
    main()
