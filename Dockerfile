FROM python:3.14-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app HOME=/tmp
WORKDIR /app
COPY requirements-base.txt .
RUN pip install --no-cache-dir -r requirements-base.txt
COPY .streamlit ./.streamlit
COPY honeylab ./honeylab
COPY dashboard ./dashboard
RUN mkdir -p /data/geo /data/quarantine && chown -R 999:999 /data
USER 999:999

FROM base AS analysis
USER 0:0
ENV HF_HOME=/models
COPY requirements.txt .
RUN pip install --no-cache-dir torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir -r requirements.txt \
 && python -c "from sentence_transformers import SentenceTransformer as S; S('sentence-transformers/all-MiniLM-L6-v2')"
ENV HF_HUB_OFFLINE=1
COPY notebooks ./notebooks
COPY tests ./tests
COPY pyproject.toml .
ENTRYPOINT ["python", "-m", "honeylab"]
