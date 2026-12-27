FROM python:3.12-slim

WORKDIR /workspace

# Install the pinned transitive dependency set (api/requirements.lock.txt is generated from
# api/requirements.txt; see docs/DEPENDENCY_SCAN.md for the exact inventory).
COPY api/requirements.lock.txt /workspace/api/requirements.lock.txt
RUN pip install --no-cache-dir -r /workspace/api/requirements.lock.txt

COPY api/app /workspace/api/app
COPY tests /workspace/tests
COPY tools /workspace/tools
COPY data /workspace/data
COPY docs /workspace/docs

ENV PYTHONPATH=/workspace/api

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
