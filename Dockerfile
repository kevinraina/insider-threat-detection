FROM python:3.11-slim

WORKDIR /app

COPY . .

RUN pip install --no-cache-dir \
    fastapi==0.100.0 \
    uvicorn==0.42.0 \
    pydantic==1.10.13 \
    starlette==0.27.0 \
    scikit-learn==1.8.0 \
    pandas==3.0.1 \
    numpy==2.4.3 \
    xgboost==3.2.0 \
    shap==0.51.0 \
    python-multipart==0.0.22 \
    jinja2==3.1.6 \
    joblib==1.5.3 \
    python-dateutil==2.9.0.post0 \
    six==1.17.0 \
    tqdm==4.67.3

EXPOSE 5000

CMD ["uvicorn", "api.app:app", "--host", "0.0.0.0", "--port", "5000"]