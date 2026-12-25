FROM alpine:latest
RUN apk add --no-cache nginx python3 bash su-exec \
    && addgroup -g 1000 app \
    && adduser -D -H -u 1000 -G app -s /sbin/nologin app \
    && mkdir -p /app /logs/nginx /logs/app \
    && chown -R app:app /app /logs/app
COPY nginx.conf /etc/nginx/nginx.conf
COPY app.py /app/app.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 80
ENTRYPOINT ["/entrypoint.sh"]
