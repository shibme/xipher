FROM cgr.dev/chainguard/static:latest
ARG TARGETARCH
COPY ./dist/xipher-cli_linux_${TARGETARCH}*/xipher /
USER 65532:65532
ENTRYPOINT ["/xipher"]
