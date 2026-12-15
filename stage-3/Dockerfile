FROM python:3.12-slim
WORKDIR /app
COPY versions.py contract.py fleet.py journal.py policy.py joint.py server.py dashboard.html ./
ENV PORT=8080 PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "server.py"]
