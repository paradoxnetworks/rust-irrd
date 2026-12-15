FROM python:3.12-slim
RUN apt-get update -q && apt-get install -y -q gcc libpq-dev gnupg rustc cargo libffi-dev >/dev/null && pip install -q "irrd>=4.4,<5"
CMD ["sh", "-c", "mkdir -p /run/irrd /tmp/gpg && chmod 700 /tmp/gpg && irrd_database_upgrade --config /etc/irrd.yaml && exec irrd --foreground --config /etc/irrd.yaml"]
