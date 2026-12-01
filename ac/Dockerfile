FROM alpine:3.20

RUN apk add --no-cache openssl bash

WORKDIR /ac

COPY openssl/ /ac/openssl/
COPY scripts/ /ac/scripts/

RUN chmod +x /ac/scripts/*

CMD ["sleep", "infinity"]