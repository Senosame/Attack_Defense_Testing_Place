FROM alpine:latest
RUN apk add --no-cache python3 bash curl
COPY revshell_listener.py /opt/attacker/revshell_listener.py
RUN chmod +x /opt/attacker/revshell_listener.py
WORKDIR /attacks
CMD ["tail", "-f", "/dev/null"]
