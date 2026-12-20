FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY webshield_pro/ ./webshield_pro/
CMD ["python", "-u", "webshield_pro/webshield_mcp_server.py"]
