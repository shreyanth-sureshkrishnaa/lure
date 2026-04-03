FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ssh_sensor.py .

RUN mkdir -p /app/logs

EXPOSE 2222

CMD ["python", "-u", "ssh_sensor.py"]
