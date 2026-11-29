FROM node:24-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci || npm install
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=builder /app/dist /usr/share/nginx/html
RUN printf 'server {\n\
  listen 8080;\n\
  server_tokens off;\n\
  add_header Content-Security-Policy "default-src '\''self'\''; script-src '\''self'\''; style-src '\''self'\'' '\''unsafe-inline'\''; img-src '\''self'\'' data:; font-src '\''self'\''; connect-src '\''self'\''; object-src '\''none'\''; base-uri '\''self'\''; form-action '\''self'\''; frame-ancestors '\''none'\'';" always;\n\
  add_header X-Frame-Options "DENY" always;\n\
  add_header X-Content-Type-Options "nosniff" always;\n\
  add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n\
  add_header Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=()" always;\n\
  location /api/ {\n\
    proxy_pass http://proofrail-api:8000;\n\
    proxy_set_header Host $host;\n\
    proxy_set_header X-Forwarded-Proto $scheme;\n\
  }\n\
  location = /healthz { proxy_pass http://proofrail-api:8000; }\n\
  location = /livez { proxy_pass http://proofrail-api:8000; }\n\
  location = /readyz { proxy_pass http://proofrail-api:8000; }\n\
  location / {\n\
    try_files $uri /index.html;\n\
  }\n\
}\n' > /etc/nginx/conf.d/default.conf
EXPOSE 8080
