from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.pipeline import Pipeline

class DataPreprocessing:

    def __init__(self, logger):
        self.logger = logger

    def build(self, df):

        self.logger.info("Building Preprocessing Pipeline")

        categorical = ["department"]
        numeric = [col for col in df.columns
                   if col not in categorical + ["insider_risk"]]

        preprocessor = ColumnTransformer([
            ("num", StandardScaler(), numeric),
            ("cat", OneHotEncoder(handle_unknown="ignore"), categorical)
        ])

        return preprocessor