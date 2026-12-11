FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROXY_HOST=0.0.0.0 \
    PROXY_PORT=8888 \
    CONTROL_HOST=0.0.0.0 \
    CONTROL_PORT=8889

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY safety_proxy ./safety_proxy
COPY pytest.ini ./

RUN useradd --create-home --shell /usr/sbin/nologin oxproxy \
    && chown -R oxproxy:oxproxy /app

USER oxproxy

EXPOSE 8888 8889

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8889/health', timeout=3)" || exit 1

CMD ["python", "-m", "safety_proxy.main"]
