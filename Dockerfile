FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=7860
WORKDIR /app
RUN useradd --create-home --uid 1000 pcg
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=pcg:pcg app.py ./
COPY --chown=pcg:pcg backend/ ./backend/
COPY --chown=pcg:pcg frontend/ ./frontend/
RUN mkdir -p /data && chown pcg:pcg /data
USER pcg
EXPOSE 7860
CMD ["gunicorn","--bind","0.0.0.0:7860","--workers","1","--threads","4","--timeout","90","app:app"]
