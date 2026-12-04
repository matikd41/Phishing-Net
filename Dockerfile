FROM python:3.11-slim

WORKDIR /app
ENV HF_HOME=/app/hf_cache

# CPU-only PyTorch: the server has no GPU and this build is much smaller
RUN pip install --no-cache-dir torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download MiniLM while building, so the service doesn't need the internet when it starts
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')"

COPY model_api.py phishing_detector.py features.py link_rules.py template_match.py \
     final_decision.py train_embed.py train_model.py \
     phishing_model_embed.pkl template_library.pkl ./

# run as a normal user, not root
RUN useradd --no-create-home appuser && chown -R appuser /app
USER appuser
ENV HF_HUB_OFFLINE=1

EXPOSE 8000
CMD ["uvicorn", "model_api:app", "--host", "0.0.0.0", "--port", "8000"]
