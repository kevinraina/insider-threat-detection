import pandas as pd
from sklearn.model_selection import train_test_split

class DataIngestion:

    def __init__(self, config, logger):
        self.config = config
        self.logger = logger

    def run(self):

        self.logger.info("Starting Data Ingestion")

        df = pd.read_csv(self.config["data"]["raw_data_path"])

        self.logger.info(f"Dataset loaded with shape: {df.shape}")

        train, test = train_test_split(
            df,
            test_size=self.config["model"]["test_size"],
            random_state=self.config["model"]["random_state"],
            stratify=df["insider_risk"]
        )

        train.to_csv("data/processed/train.csv", index=False)
        test.to_csv("data/processed/test.csv", index=False)

        self.logger.info("Data split completed")

        return train, test