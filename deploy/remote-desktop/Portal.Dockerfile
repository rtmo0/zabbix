FROM node:22-alpine AS web
WORKDIR /app
COPY deploy/remote-desktop/portal/package*.json ./
RUN npm ci --ignore-scripts
COPY deploy/remote-desktop/portal/*.tsx ./
RUN npm run build

FROM golang:1.25 AS server
WORKDIR /src
COPY src/go/ .
RUN CGO_ENABLED=0 go build -o /portal ./cmd/zabbix_portal

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=server /portal /portal
COPY --from=web /app/dist/app.js /srv/app.js
COPY deploy/remote-desktop/portal/index.html deploy/remote-desktop/portal/app.css /srv/
COPY deploy/remote-desktop/portal/novnc/ /srv/novnc/
COPY deploy/remote-desktop/portal/studio-mark.svg /srv/studio-mark.svg
USER nonroot
ENTRYPOINT ["/portal"]
