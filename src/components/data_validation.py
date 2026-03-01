class DataValidation:

    def __init__(self, config, logger):
        self.expected_columns = config["data"]["expected_columns"]
        self.logger = logger

    def run(self, df):

        self.logger.info("Starting Data Validation")

        if list(df.columns) != self.expected_columns:
            raise ValueError("Column mismatch detected")

        if df.isnull().sum().sum() > 0:
            raise ValueError("Missing values found")

        if df["insider_risk"].nunique() != 2:
            raise ValueError("Target column invalid")

        self.logger.info("Data Validation Successful")