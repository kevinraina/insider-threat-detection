import joblib
from pathlib import Path
from tqdm import tqdm
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import f1_score, classification_report


class ModelTrainer:

    def __init__(self, config, logger):
        self.config = config
        self.logger = logger

    def get_models(self, y_train):

        scale_pos_weight = (y_train == 0).sum() / (y_train == 1).sum()

        return {
            "logistic_regression": LogisticRegression(
                max_iter=self.config["model"]["algorithms"]["logistic_regression"]["max_iter"],
                class_weight="balanced"
            ),

            "random_forest": RandomForestClassifier(
                n_estimators=self.config["model"]["algorithms"]["random_forest"]["n_estimators"],
                max_depth=self.config["model"]["algorithms"]["random_forest"]["max_depth"],
                random_state=42,
                class_weight="balanced"
            ),

            "xgboost": XGBClassifier(
                n_estimators=self.config["model"]["algorithms"]["xgboost"]["n_estimators"],
                learning_rate=self.config["model"]["algorithms"]["xgboost"]["learning_rate"],
                max_depth=self.config["model"]["algorithms"]["xgboost"]["max_depth"],
                eval_metric="logloss",
                scale_pos_weight=scale_pos_weight,
                random_state=42
            )
        }

    def train(self, X_train, y_train, X_test, y_test):

        models = self.get_models(y_train)

        best_score = 0
        best_model = None
        best_name = None

        self.logger.info("Starting Model Training")

        for name in tqdm(models.keys(), desc="Training Models"):

            model = models[name]
            self.logger.info(f"Training {name}")

            model.fit(X_train, y_train)

            preds = model.predict(X_test)
            score = f1_score(y_test, preds)

            report = classification_report(y_test, preds)

            self.logger.info(f"{name} F1 Score: {score}")
            self.logger.info(f"\n{name} Classification Report:\n{report}")

            if score > best_score:
                best_score = score
                best_model = model
                best_name = name

        model_dir = Path("artifacts/models")
        model_dir.mkdir(exist_ok=True, parents=True)

        model_path = model_dir / f"{best_name}.pkl"
        joblib.dump(best_model, model_path)

        self.logger.info(f"Best Model Selected: {best_name} | F1: {best_score}")

        return best_model