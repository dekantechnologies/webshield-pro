FROM python:3.12-slim
WORKDIR /app
COPY webshield_pro/ ./webshield_pro/
CMD ["python", "webshield_pro/webshield_mcp_server.py"]
