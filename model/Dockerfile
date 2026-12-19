# ProVerif 2.05 from opam, for the hitl formal model. Build once, run with --rm.
FROM ocaml/opam:debian-12-ocaml-4.14 AS build
RUN opam install -y proverif && cp "$(opam var bin)/proverif" /tmp/proverif
FROM debian:12-slim
COPY --from=build /tmp/proverif /usr/local/bin/proverif
WORKDIR /m
ENTRYPOINT ["proverif"]
