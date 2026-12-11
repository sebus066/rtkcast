FROM rust:alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
RUN cargo build --release --locked

FROM scratch
COPY --from=build /src/target/release/rtkcast /rtkcast
EXPOSE 2101 8080
ENTRYPOINT ["/rtkcast", "--config", "/config/rtkcast.toml"]
