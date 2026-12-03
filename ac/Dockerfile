FROM alpine:3.20

RUN apk add --no-cache openssl bash

WORKDIR /ac

COPY openssl/ /ac/openssl/
COPY scripts/ /ac/scripts/

RUN sed -i 's/\r$//' /ac/scripts/* && chmod +x /ac/scripts/*

CMD ["sleep", "infinity"]