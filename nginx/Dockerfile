FROM nginx:alpine

# Required for the docker-compose HEALTHCHECK probe
# (curl -f http://localhost:9000/health) — nginx:alpine does not ship
# curl by default, so without this the backend never reports "healthy"
# and aegis-gate's depends_on: condition: service_healthy blocks forever.
RUN apk add --no-cache curl

# Replace the default Nginx configuration with our custom backend rules
COPY backend.conf /etc/nginx/conf.d/default.conf

EXPOSE 9000