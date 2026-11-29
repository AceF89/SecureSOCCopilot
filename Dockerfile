# SecureSOCCopilot triage API over a simulated day.
#   docker build -t securesoc .
#   docker run --rm -p 8000:8000 securesoc
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[server]" && rm -rf /root/.cache \
 && useradd --create-home --uid 1000 app
USER app
ENV SECURESOC_DRY_RUN_ONLY=false
EXPOSE 8000
ENTRYPOINT ["securesoc"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
