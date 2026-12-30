FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 app && mkdir /data && chown app /data
COPY app app
COPY web web
VOLUME /data
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:8000/healthz',timeout=3)"
# hosts attach the storage as root: hand it to "app", then run the site as "app", not root
# access logs stay off: Google's one-time sign-in codes appear in the callback address
CMD ["sh", "-c", "chown -R app /data && HOME=/tmp exec setpriv --reuid=app --regid=app --init-groups uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log"]
