import yaml
from src.utils.logger import setup_logger
from src.components.data_ingestion import DataIngestion
from src.components.data_validation import DataValidation
from src.components.data_preprocessing import DataPreprocessing
from src.components.model_trainer import ModelTrainer

class TrainingPipeline:

    def run(self):

        logger = setup_logger()
        logger.info("Pipeline Started")

        config = yaml.safe_load(open("src/config/config.yaml"))

        # Ingestion
        ingestion = DataIngestion(config, logger)
        train, test = ingestion.run()

        # Validation
        validator = DataValidation(config, logger)
        validator.run(train)

        # Preprocessing
        preprocessor_builder = DataPreprocessing(logger)
        preprocessor = preprocessor_builder.build(train)

        X_train = train.drop("insider_risk", axis=1)
        y_train = train["insider_risk"]

        X_test = test.drop("insider_risk", axis=1)
        y_test = test["insider_risk"]

        X_train = preprocessor.fit_transform(X_train)
        X_test = preprocessor.transform(X_test)

        # Training
        trainer = ModelTrainer(config, logger)
        trainer.train(X_train, y_train, X_test, y_test)

        logger.info("Pipeline Completed Successfully")

if __name__ == "__main__":
    t1 = TrainingPipeline()
    t1.run()