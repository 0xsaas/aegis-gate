FROM alpine:latest

# Install dependencies including dos2unix to strip Windows CRLF issues
RUN apk add --no-cache bash curl jq dos2unix

WORKDIR /workspace
COPY attack.sh .

# Ensure line endings are Unix standard and grant execution permissions
RUN dos2unix attack.sh && chmod +x attack.sh

CMD ["./attack.sh"]