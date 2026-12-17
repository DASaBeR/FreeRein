# The SDK stage runs on the build machine's own platform: the framework-dependent, RID-less publish output (with
# runtimes/linux-x64 and runtimes/linux-arm64 natives) works on both target images, so nothing compiles under emulation.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props global.json FreeRein.sln ./
COPY src/ ./src/
RUN dotnet publish src/FreeRein.Relay/FreeRein.Relay.csproj -c Release -o /app --no-self-contained
# The chiseled runtime has no shell, so the data directory is prepared here.
RUN mkdir -p /data-dir

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /app .
# /data must exist and belong to the non-root 'app' user (UID 1654): Docker seeds a new named volume from the
# image's directory, ownership included. Without this the volume is root-owned and SQLite cannot open relay.db.
COPY --from=build --chown=1654:1654 /data-dir /data
# Chiseled images ship a non-root 'app' user and no shell/curl.
USER app
EXPOSE 8080
ENTRYPOINT ["dotnet", "FreeRein.Relay.dll"]

