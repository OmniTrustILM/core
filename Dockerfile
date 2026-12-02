# Optimize stage
FROM eclipse-temurin:25-jdk-alpine AS optimize

COPY data/target/*.jar /app/app.jar

WORKDIR /app

# List jar modules
RUN jar xf app.jar
RUN jdeps \
  --ignore-missing-deps \
  --print-module-deps \
  --multi-release 21 \
  --recursive \
  --class-path 'BOOT-INF/lib/*' \
  app.jar > modules.txt

# Create a custom Java runtime
# - 'jdk.crypto.ec' is required for elliptic-curve cryptography support.
# - 'jdk.naming.dns' is required for DNS lookups for ACME challenges.
# These modules can be overridden or extended using the ADDITIONAL_MODULES environment variable.
ENV ADDITIONAL_MODULES=jdk.crypto.ec,jdk.naming.dns
RUN $JAVA_HOME/bin/jlink \
  --add-modules $(cat modules.txt),${ADDITIONAL_MODULES} \
  --strip-debug \
  --no-man-pages \
  --no-header-files \
  --compress=2 \
  --output /javaruntime

# Package stage
FROM alpine:3.24

ENV JAVA_HOME=/opt/jre
ENV PATH="${JAVA_HOME}/bin:${PATH}"

# copy optimized JRE
COPY --from=optimize /javaruntime $JAVA_HOME

# email address is placeholder and should be replaced with actual contact email address for issues related to this image
LABEL org.opencontainers.image.authors="ILM <support@otilm.com>"

# add non root user ilm
RUN addgroup --system --gid 10001 ilm && adduser --system --home /opt/otilm --uid 10001 --ingroup ilm ilm

# Pick up Alpine security fixes published after the alpine:3.24 image was built.
# A per-run value stops the build cache replaying an upgrade layer made before those fixes existed.
ARG APK_UPGRADE_RUN
RUN apk update && \
  apk --no-cache upgrade && \
  apk add --no-cache curl

COPY data/docker /
COPY data/target/*.jar /opt/otilm/app.jar

WORKDIR /opt/otilm

# default environment variables
ENV DB_SCHEMA=core
ENV PORT=8080
ENV HEADER_NAME=ssl-client-cert
ENV SCHEDULED_TASKS_ENABLED=true
ENV BROKER_HOST=
ENV BROKER_PORT=5672
ENV BROKER_VIRTUAL_HOST=/
ENV PROVISIONING_API_URL=http://localhost:8080
ENV PROVISIONING_API_KEY=

USER 10001

ENTRYPOINT ["/opt/otilm/entry.sh"]
