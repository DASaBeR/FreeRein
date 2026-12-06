# Build context: the spike/ folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Spike.Common/ Spike.Common/
COPY relay/ relay/
RUN dotnet publish relay/Relay.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
# /data holds the optional self-signed cert; owned by the non-root 'app' user so named volumes inherit it.
RUN mkdir /data && chown app:app /data
USER app
ENV RELAY_DATADIR=/data RELAY_HTTP_PORT=8080 RELAY_HTTPS_PORT=8443
EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s CMD ["dotnet", "freerein-relay.dll", "healthcheck"]
ENTRYPOINT ["dotnet", "freerein-relay.dll"]
