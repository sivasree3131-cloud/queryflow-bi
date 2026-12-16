FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m -u 1000 user && mkdir -p /app/data && chown -R user /app
USER user
ENV PORT=7860
EXPOSE 7860
CMD ["python", "app.py"]
