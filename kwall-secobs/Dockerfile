FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json angular.json tsconfig.json ./
COPY src ./src
RUN npm ci && npm run build

FROM nginx:1.27-alpine
COPY --from=builder /app/dist/kwall-secobs/browser /usr/share/nginx/html
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
