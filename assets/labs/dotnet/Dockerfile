# syntax=docker/dockerfile:1.7
# vapt-squad lab image for an ASP.NET Core app: a throwaway copy of the published app.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env files, keys, bin/ or obj/ folders).
# NuGet packages are restored at build time, with network; the running lab has none.
# DOTNET picks the SDK and runtime (9.0 or 10.0) from the project's TargetFramework; older targets run on 9.0.

ARG DOTNET=9.0
FROM mcr.microsoft.com/dotnet/sdk:9.0@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84 AS sdk-9.0
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS sdk-10.0
FROM mcr.microsoft.com/dotnet/aspnet:9.0@sha256:22db800f670f4c21327f463df2a0bc8f0947b44f58c13e582ab4ed7e34310f3e AS run-9.0
FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7 AS run-10.0

FROM sdk-${DOTNET} AS build
ARG APP_DIR=.
ARG PROJECT
COPY . /src
WORKDIR /src/${APP_DIR}
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
RUN dotnet publish "${PROJECT}" -c Release -o /out -p:UseAppHost=false

FROM run-${DOTNET}
ARG APP_DIR=.
ARG ASSEMBLY
LABEL io.vapt-squad.lab="dotnet"
RUN mkdir -p /data && chown 10001 /data
COPY --from=build /out /app
COPY .vapt-lab/entrypoint.sh /opt/vapt-lab/
ENV VAPT_LAB_ASSEMBLY=${ASSEMBLY} DOTNET_ROLL_FORWARD=Major DOTNET_CLI_TELEMETRY_OPTOUT=1 HOME=/data \
    ASPNETCORE_ENVIRONMENT=Production
USER 10001
WORKDIR /app
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
