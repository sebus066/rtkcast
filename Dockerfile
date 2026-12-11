FROM rust:alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
RUN cargo build --release --locked

FROM scratch
COPY --from=build /src/target/release/rtkcast /rtkcast
# Dans le conteneur l'interface web doit écouter partout : c'est docker-compose qui la
# limite à 127.0.0.1 côté machine (ports: "127.0.0.1:8080:8080").
ENV RTKCAST_HTTP_BIND=0.0.0.0
USER 65532:65532
EXPOSE 2101 8080
ENTRYPOINT ["/rtkcast", "--config", "/config/rtkcast.toml"]
