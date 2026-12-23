FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 SHARE_DATA=/data
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY share share
RUN useradd --system --uid 10001 share && mkdir /data && chown share /data
USER share
VOLUME /data
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request as r; r.urlopen('http://127.0.0.1:8000/share/healthz')"
CMD ["uvicorn", "--factory", "share.app:create_app", "--host", "0.0.0.0", "--no-access-log"]
