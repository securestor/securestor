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

# Install dependencies with legacy peer deps to handle TypeScript version conflicts
RUN for try in 1 2 3 4 5; do npm ci --legacy-peer-deps && exit 0; echo "interrupted, attempt $try of 5"; sleep 5; done; exit 1

# Copy source code
COPY . .

# Build the application, without the source maps that would publish its source
ENV GENERATE_SOURCEMAP=false
RUN npm run build

# Stage 2: Serve with nginx
FROM nginx:alpine

# Copy custom nginx configuration as a template; the official nginx entrypoint
# substitutes ${API_UPSTREAM} at container start (other $vars are left intact).
ENV API_UPSTREAM=http://api:8080
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY docker-entrypoint.d/40-securestor-config.sh /docker-entrypoint.d/40-securestor-config.sh

# Copy built assets from builder stage
COPY --from=builder /app/build /usr/share/nginx/html

# Add healthcheck
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --quiet --tries=1 --spider http://localhost:3000/ || exit 1

# Expose port
EXPOSE 3000

# Start nginx
CMD ["nginx", "-g", "daemon off;"]
