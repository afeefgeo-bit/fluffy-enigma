FROM python:3.11-slim

WORKDIR /app
COPY . /app

ENV HOST=0.0.0.0
ENV PORT=8080
ENV PORTFOLIO_DB_PATH=/app/data/portfolio.db

RUN mkdir -p /app/data /app/uploads
EXPOSE 8080

CMD ["python3", "server.py"]
