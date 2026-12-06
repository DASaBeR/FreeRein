FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props global.json FreeRein.sln ./
COPY src/ ./src/
RUN dotnet publish src/FreeRein.Relay/FreeRein.Relay.csproj -c Release -o /app --no-self-contained

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /app .
# Chiseled images ship a non-root 'app' user and no shell/curl.
USER app
EXPOSE 8080
ENTRYPOINT ["dotnet", "FreeRein.Relay.dll"]

