FROM python:3.12-slim

LABEL org.opencontainers.image.title="SecGen" \
      org.opencontainers.image.authors="Ricardo Riveira" \
      org.opencontainers.image.description="Security event generator for FortiSIEM, FortiAnalyzer and FortiSOAR lab testing" \
      org.opencontainers.image.licenses="NOASSERTION"

WORKDIR /app
COPY app.py README.md ./
COPY secgen ./secgen
COPY static ./static
RUN mkdir -p /app/data/pcaps

# Runs as root on purpose: pcap replay (AF_PACKET) needs CAP_NET_RAW. Use only on a trusted lab network.
ENV SECGEN_HOST=0.0.0.0 \
    SECGEN_PORT=8088 \
    SECGEN_DATA=/app/data \
    PYTHONUNBUFFERED=1

VOLUME ["/app/data"]
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os,urllib.request as u; u.urlopen('http://127.0.0.1:%s/api/job' % os.environ.get('SECGEN_PORT','8088'), timeout=4)" || exit 1

CMD ["python3", "app.py"]
