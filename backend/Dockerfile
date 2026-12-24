FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
RUN groupadd --system signalscope && useradd --system --gid signalscope --home-dir /app --no-create-home signalscope
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=signalscope:signalscope app ./app
COPY --chown=signalscope:signalscope tests ./tests
RUN chown signalscope:signalscope /app
USER signalscope
EXPOSE 8000 5514/udp 5514/tcp
CMD ["uvicorn", "app.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
