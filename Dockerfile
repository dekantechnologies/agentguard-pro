FROM python:3.12-slim
WORKDIR /app
COPY agentguard_pro/ ./agentguard_pro/
CMD ["python", "agentguard_pro/agentguard_mcp_server.py"]
