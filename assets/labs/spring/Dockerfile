# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a Spring Boot app: a throwaway copy of the packaged jar.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env files, keys or dependency folders).
# Dependencies are installed at build time, with network; the running lab has none.

FROM maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS maven
FROM gradle:8-jdk21@sha256:adf6cd779c62cc08c75cf243a59a37db42a60640a78e6f87aa8e097d32441178 AS build
ARG APP_DIR=.
ARG BUILD_TOOL=maven
COPY --from=maven /usr/share/maven /usr/share/maven
RUN ln -s /usr/share/maven/bin/mvn /usr/bin/mvn
COPY . /src
WORKDIR /src/${APP_DIR}
RUN if [ "$BUILD_TOOL" = "gradle" ]; then \
      if [ -x ./gradlew ]; then ./gradlew --no-daemon -q bootJar -x test; else gradle --no-daemon -q bootJar -x test; fi; \
    else \
      if [ -x ./mvnw ]; then ./mvnw -B -q -DskipTests package; else mvn -B -q -DskipTests package; fi; \
    fi \
 && jar=$(ls build/libs/*.jar target/*.jar 2>/dev/null | grep -v -e plain -e sources -e javadoc | head -1) \
 && test -n "$jar" && cp "$jar" /app.jar

FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
LABEL io.vapt-squad.lab="spring"
RUN useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app && mkdir -p /data /app && chown app /data
COPY --from=build --chown=app /app.jar /app/app.jar
COPY .vapt-lab/entrypoint.sh /opt/vapt-lab/
USER 10001
WORKDIR /app
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
