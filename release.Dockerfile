# GoReleaser's image: the release binary, dashboard included, on
# distroless. For building from source, see Dockerfile.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/lift /lift
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/lift"]
CMD ["serve", "--in-cluster", "--listen", ":8080", "--auth", "kubernetes", "--watch", "--metrics-listen", ":9090"]
