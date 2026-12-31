# Multi-stage build for optimized production frontend

# Stage 1: Build the React application
FROM node:22-alpine AS builder

WORKDIR /app

# Build argument for edition (default to enterprise)
ARG REACT_APP_EDITION=enterprise
ENV REACT_APP_EDITION=${REACT_APP_EDITION}

# Accept build arguments for tenant configuration
ARG REACT_APP_DEFAULT_TENANT=admin
# Production defaults: no dev tenant switcher, and API calls go to the page's
# own origin (empty API URL). Base domain and default tenant can be changed at
# container start with SECURESTOR_BASE_DOMAIN / SECURESTOR_DEFAULT_TENANT.
ARG REACT_APP_DEV_MODE=false
ARG REACT_APP_BASE_DOMAIN=localhost
ARG REACT_APP_API_URL=
ARG REACT_APP_BACKEND_PORT=8080
ENV REACT_APP_DEFAULT_TENANT=${REACT_APP_DEFAULT_TENANT}
ENV REACT_APP_DEV_MODE=${REACT_APP_DEV_MODE}
ENV REACT_APP_BASE_DOMAIN=${REACT_APP_BASE_DOMAIN}
ENV REACT_APP_API_URL=${REACT_APP_API_URL}
ENV REACT_APP_BACKEND_PORT=${REACT_APP_BACKEND_PORT}

# Copy package files
COPY package*.json ./

# Install dependencies. npm skips a native package whose download fails and still
# reports success, so check that the build tools load
RUN for try in 1 2 3 4 5; do npm ci && node -e "require('lightningcss'); import('rolldown')" && exit 0; echo "interrupted, attempt $try of 5"; sleep 5; done; exit 1

# Copy source code
COPY . .

# Build the application, readable for the user nginx runs as whatever the
# modes of the checkout
RUN npm run build && chmod -R a+rX build

# Stage 2: Serve with nginx
FROM nginx:alpine

# Copy custom nginx configuration as a template; the official nginx entrypoint
# substitutes ${API_UPSTREAM} at container start (other $vars are left intact).
ENV API_UPSTREAM=http://api:8080
ENV NGINX_ENVSUBST_OUTPUT_DIR=/tmp/nginx/conf.d
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY docker-entrypoint.d/ /docker-entrypoint.d/
RUN rm -f /etc/nginx/conf.d/default.conf && chmod -R a+rX /etc/nginx && chmod 755 /docker-entrypoint.d /docker-entrypoint.d/*.sh

# Copy built assets from builder stage
COPY --from=builder /app/build /usr/share/nginx/html

# Run as the image's nginx user, by number so that Kubernetes can check it is
# not root. nginx writes only to /tmp, so the rest can be read-only.
USER 101:101

# Stop the build if nginx would not start with this configuration
RUN /docker-entrypoint.sh nginx -t && rm -rf /tmp/nginx

# Add healthcheck
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --quiet --tries=1 --spider http://127.0.0.1:3000/health || exit 1

# Expose port
EXPOSE 3000

# Start nginx
CMD ["nginx", "-g", "daemon off;"]
