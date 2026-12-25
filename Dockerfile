# .NET uygulamasını derleme aşaması
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY ["SemgrepService.csproj", "./"]
RUN dotnet restore "SemgrepService.csproj"

COPY . .
RUN dotnet publish "SemgrepService.csproj" \
    -c Release \
    -o /app/publish \
    /p:UseAppHost=false

# Çalışma ortamı
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final

USER root

# Git ve Python kurulumu
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        python3 \
        python3-venv \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Semgrep için bağımsız Python ortamı oluştur
RUN python3 -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir semgrep

ENV PATH="/opt/semgrep/bin:${PATH}"
ENV ASPNETCORE_URLS="http://+:8080"
ENV ASPNETCORE_ENVIRONMENT="Production"

WORKDIR /app

COPY --from=build /app/publish .

EXPOSE 8080

ENTRYPOINT ["dotnet", "SemgrepService.dll"]