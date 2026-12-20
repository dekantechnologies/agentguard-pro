FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY agentguard_pro/ ./agentguard_pro/
CMD ["python", "-u", "agentguard_pro/agentguard_mcp_server.py"]
