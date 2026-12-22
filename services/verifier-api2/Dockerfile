# Pinned walt.id Verifier2 (OID4VP 1.0 + DCQL) image for reproducible Railway template deploys.
FROM docker.io/waltid/verifier-api2:1.3.3@sha256:8b4fc5a6d53919abd0222b162127fa3698528ad7637d858f15686762b37b3615

# Keep idle JVM memory low on Railway by returning unused heap pages to the OS.
ENV JAVA_TOOL_OPTIONS="-XX:+UseG1GC -XX:G1PeriodicGCInterval=60000 -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=25 -XX:MaxRAMPercentage=75" \
    VERIFIER_WEB_HOST="::" \
    PORT="7004" \
    VERIFIER_CLIENT_NAME="OID4VP Verifier" \
    VERIFIER_URL_HOST="openid4vp://authorize"

COPY config/ /waltid-verifier-api2/config/

EXPOSE 7004
