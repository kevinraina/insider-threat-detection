from fastapi import FastAPI
import joblib
import pandas as pd
from api.schema import InsiderInput

app = FastAPI()

model = joblib.load("artifacts/models/xgboost.pkl")

@app.get("/")
def health():
    return {"status": "Insider Threat API Running"}

@app.post("/predict")
def predict(data: InsiderInput):

    df = pd.DataFrame([data.dict()])
    prediction = model.predict(df)

    return {
        "insider_risk_prediction": int(prediction[0])
    }