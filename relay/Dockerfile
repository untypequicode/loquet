# Le relais, sans Nix : `docker compose up -d` dans ce dossier. Le contexte est la racine du
# dépôt, dont seuls ces fichiers servent.
FROM rust:1-alpine AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY relay relay
# Cargo lit aussi l'autre paquet du dépôt, sans le compiler.
RUN mkdir src data && touch src/lib.rs \
 && cargo build --release --locked --package loquet-relay

FROM scratch
COPY --from=build /build/target/release/loquet-relay /bin/loquet-relay
COPY --from=build --chown=65532:65532 /build/data /data
USER 65532:65532
EXPOSE 51877/udp
HEALTHCHECK --start-period=10s --start-interval=1s CMD ["/bin/loquet-relay", "health"]
ENTRYPOINT ["/bin/loquet-relay"]
