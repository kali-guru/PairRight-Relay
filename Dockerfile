FROM python:3.15-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PAIRRIGHT_DATA=/data PAIRRIGHT_SWEEP=1
WORKDIR /app
COPY requirements.txt .
# Apply current Debian fixes, and leave out the installer that the relay never runs.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir -r requirements.txt && pip uninstall -y pip \
    && useradd --system --uid 10001 --create-home relay \
    && install -d -o relay -g relay -m 0700 /data
COPY relay/ ./relay/
USER relay
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=4s --start-period=8s --retries=3 CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"]
CMD ["gunicorn","--bind","0.0.0.0:8080","--workers","1","--threads","4","--timeout","90","relay:create_app()"]
