# Bernarp.Sso.GoogleOpenId

[![C#](https://img.shields.io/badge/C%23-14-239120?style=for-the-badge&logo=dotnet&logoColor=white)](https://learn.microsoft.com/dotnet/csharp/)
[![.NET](https://img.shields.io/badge/.NET-10.0-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![OIDC](https://img.shields.io/badge/Google-OpenID%20Connect-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://developers.google.com/identity/openid-connect/openid-connect)

Легковесный stateless-модуль аутентификации и авторизации по **Google OpenID Connect (ID Token)** без зависимостей от EF Core, PostgreSQL, BouncyCastle и секретов `Bernarp.Sso.SDK`.

---

## Подключение

### 1. Регистрация в DI (`Program.cs` / `HostModulesExtensions.cs`)

```csharp
using Bernarp.Sso.GoogleOpenId.Extensions;

builder.Services.AddBernarpGoogleOpenId(builder.Configuration);
```

### 2. Конвейер HTTP (`Program.cs`)

```csharp
app.UseAuthentication();
app.UseAuthorization();
app.UseBernarpGoogleOpenId(); // заполняет IGoogleOpenIdContextAccessor и Serilog/ILogger scope
```

### 3. Защита эндпоинтов

```csharp
using Bernarp.Sso.Abstractions.Constants;

app.MapPost("/api/sheets/sync", handler)
   .RequireAuthorization(BernarpAuthorizationPolicies.GoogleOpenId);
```

### 4. Получение идентичности в хендлерах

```csharp
// Через HttpContext:
var identity = httpContext.RequireGoogleOpenIdIdentity();

// Или в любом сервисе ниже по стеку через DI:
var current = googleOpenIdContextAccessor.Current;
```

---

## Конфигурация (`appsettings.json`)

```json
{
  "GoogleOpenId": {
    "Enabled": true,
    "MetadataAddress": "https://accounts.google.com/.well-known/openid-configuration",
    "AllowedAudiences": [
      "1234567890-xxxxxxxx.apps.googleusercontent.com"
    ],
    "EnforceAllowlist": true,
    "RequireVerifiedEmail": true,
    "AllowedEmails": [
      "admin@example.com"
    ],
    "AllowedSubjectIds": [],
    "AllowedHostedDomains": [],
    "AllowedSpreadsheetIds": [],
    "ClockSkewSeconds": 30,
    "HttpTimeoutSeconds": 15,
    "MetadataRefreshIntervalHours": 12
  }
}
```

---

## Состав модуля

- **`Extensions/BernarpGoogleOpenIdExtensions.cs`** — `AddBernarpGoogleOpenId(...)` и `UseBernarpGoogleOpenId()`.
- **`Configuration/GoogleOpenIdOptionsValidator.cs`** — fail-fast валидация конфигурации на старте (`ValidateOnStart`).
- **`Handlers/GoogleOpenIdAuthenticationHandler.cs`** — схема `BernarpAuthenticationSchemes.GoogleOpenId` с RFC 7807 (`ProblemDetails`) ответами на `Challenge` / `Forbid`.
- **`Authorization/GoogleOpenIdAccessAuthorizationHandler.cs`** — `IAuthorizationHandler` политики `BernarpAuthorizationPolicies.GoogleOpenId`, гарантирующий проверку `email_verified`, `AllowedEmails`, `AllowedSubjectIds`, `AllowedHostedDomains` и `X-Spreadsheet-Id`.
- **`Services/GoogleOpenIdTokenValidator.cs`** — криптографическая проверка RS256/ES256 ID-токенов по JWKS с ротацией `HttpClient` через `FactoryHttpDocumentRetriever`.
- **`Services/GoogleOpenIdAccessEvaluator.cs`** — lock-free оценка политик доступа поверх кэшированного `FrozenSet<string>` snapshot.
- **`Services/GoogleOpenIdContextAccessor.cs`** & **`Middlewares/GoogleOpenIdMiddleware.cs`** — `AsyncLocal`-контекст и обогащение логов свойствами `GoogleSubject` и `GoogleEmail`.
