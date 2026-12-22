# Bernarp.Sso.GoogleOpenId

[![C#](https://img.shields.io/badge/C%23-14-239120?style=for-the-badge&logo=dotnet&logoColor=white)](https://learn.microsoft.com/dotnet/csharp/)
[![.NET](https://img.shields.io/badge/.NET-10.0-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![OIDC](https://img.shields.io/badge/Google-OpenID%20Connect-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://developers.google.com/identity/openid-connect/openid-connect)
[![RFC 7807](https://img.shields.io/badge/Errors-RFC%207807%20ProblemDetails-0A66C2?style=for-the-badge)](https://datatracker.ietf.org/doc/html/rfc7807)

Легковесный stateless-модуль аутентификации и авторизации по **Google OpenID Connect (ID Token)** для ASP.NET Core / Minimal APIs.

Спроектирован без привязки к базе данных, EF Core, PostgreSQL, BouncyCastle или секретам серверного SSO — всё, что нужно, это `Microsoft.IdentityModel.Protocols.OpenIdConnect` и `Bernarp.Sso.Abstractions`.

---

## Ключевые особенности

- **Stateless-валидация Google ID Token (`RS256` / `ES256`)** через `JsonWebTokenHandler` (`MapInboundClaims = false`) и OIDC Discovery / JWKS.
- **Безопасная работа с `IHttpClientFactory`** — собственный `FactoryHttpDocumentRetriever` создаёт свежий `HttpClient` на каждый запрос метаданных, сохраняя pooling и корректное обновление DNS.
- **Автообновление ключей JWKS** — при `SecurityTokenInvalidSignatureException` автоматически запрашивается refresh метаданных с записью в лог (`Warning`).
- **Lock-free оценка политик доступа** — `GoogleOpenIdAccessEvaluator` держит иммутабельный snapshot из `FrozenSet<string>` и атомарно обновляет его по `IOptionsMonitor.OnChange(...)`.
- **Защита на уровне Authorization Pipeline** — `GoogleOpenIdAccessAuthorizationHandler` проверяет `email_verified`, `AllowedHostedDomains`, `AllowedEmails`, `AllowedSubjectIds` и заголовок `X-Spreadsheet-Id` внутри ASP.NET Core Authorization, поэтому защищённые эндпоинты нельзя обойти неправильным порядком middleware.
- **Fail-fast валидация конфигурации (`ValidateOnStart`)** — приложение не стартует при некорректном HTTPS URL метаданных, пустом `AllowedAudiences` или пустом allowlist при включённом `EnforceAllowlist`.
- **RFC 7807 (`ProblemDetails`)** — унифицированные ответы на `401 Unauthorized`, `403 Forbidden` и `503 Service Unavailable` с `errorCode`.
- **Security-аудит и контекст логов** — логирование провалов аутентификации (`Warning` без утечки JWT), успешных входов (`Debug`), отказов доступа (`Warning`), а также автоматическое обогащение `ILogger.BeginScope` свойствами `GoogleSubject` и `GoogleEmail`.
- **`AsyncLocal`-доступ к пользователю** через `IGoogleOpenIdContextAccessor` в любом сервисе ниже по стеку.

---

## Требования и зависимости

- **.NET 10.0** (`net10.0`)
- `Microsoft.AspNetCore.App` (FrameworkReference)
- `Microsoft.IdentityModel.Protocols.OpenIdConnect`
- `Bernarp.Sso.Abstractions` (общие контракты, константы схем/политик, опции и `IBernarpProblemDetailsWriter`)

> **Примечание:** В `Bernarp.Sso.GoogleOpenId.csproj` используется `ProjectReference` на `..\Bernarp.Sso.Abstractions\Bernarp.Sso.Abstractions.csproj`. Для самостоятельной сборки вне основного Solution необходимо подключить пакет/проект `Bernarp.Sso.Abstractions`.

---

## Быстрый старт

### 1. Регистрация в DI (`Program.cs`)

```csharp
using Bernarp.Sso.GoogleOpenId.Extensions;

builder.Services.AddBernarpGoogleOpenId(builder.Configuration);
```

Можно передать кастомную секцию конфигурации или донастроить опции в коде:

```csharp
builder.Services.AddBernarpGoogleOpenId(
    builder.Configuration,
    sectionName: "GoogleOpenId",
    configure: opts => opts.ClockSkewSeconds = 60);
```

Что регистрирует `AddBernarpGoogleOpenId`:
- `AddBernarpExceptionHandler()` и `AddHttpContextAccessor()`;
- `Options<GoogleOpenIdOptions>` с `ValidateDataAnnotations()` и `ValidateOnStart()` + `GoogleOpenIdOptionsValidator`;
- именованный `HttpClient` (`GoogleOpenIdConstants.DiscoveryHttpClientName`) с таймаутом из `HttpTimeoutSeconds` (ограничен диапазоном `5..120` сек);
- singleton-сервисы `IGoogleOpenIdTokenValidator`, `IGoogleOpenIdAccessEvaluator`, `IGoogleOpenIdContextAccessor`;
- `IAuthorizationHandler` (`GoogleOpenIdAccessAuthorizationHandler`);
- схему аутентификации `BernarpAuthenticationSchemes.GoogleOpenId`;
- политику авторизации `BernarpAuthorizationPolicies.GoogleOpenId`.

### 2. Подключение в HTTP-конвейере (`Program.cs`)

```csharp
app.UseAuthentication();
app.UseAuthorization();
app.UseBernarpGoogleOpenId(); // вызывать строго ПОСЛЕ UseAuthorization()
```

### 3. Защита эндпоинтов

```csharp
using Bernarp.Sso.Abstractions.Constants;

app.MapPost("/api/sheets/sync", handler)
   .RequireAuthorization(BernarpAuthorizationPolicies.GoogleOpenId);
```

### 4. Получение идентичности вызывающего

```csharp
// В Minimal API / Endpoint:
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

### Описание параметров

| Параметр | Описание |
| :--- | :--- |
| `Enabled` | Включает/выключает Google OpenID аутентификацию. При `false` запросы получают `503 Service Unavailable` (`GoogleOpenIdDisabled`). |
| `MetadataAddress` | HTTPS URL OIDC Discovery документа (валидируется на старте). |
| `AllowedAudiences` | Список разрешённых OAuth Client ID (`aud`). При `Enabled = true` должен содержать хотя бы один элемент. |
| `EnforceAllowlist` | Включает проверку по `AllowedEmails` / `AllowedSubjectIds`. Если `true`, хотя бы один из списков должен быть непустым. |
| `RequireVerifiedEmail` | Требует claim `email_verified = true` (`403 Forbidden` если не подтверждён). |
| `AllowedEmails` | Allowlist email-адресов (сравнение без учёта регистра). |
| `AllowedSubjectIds` | Allowlist стабильных Google `sub` идентификаторов (точное сравнение). |
| `AllowedHostedDomains` | Необязательный allowlist Google Workspace доменов (`hd`). |
| `AllowedSpreadsheetIds` | Необязательный allowlist значений заголовка `X-Spreadsheet-Id`. |
| `ClockSkewSeconds` | Допустимое расхождение времени для `exp`/`nbf` (ограничивается диапазоном `0..300` сек). |
| `HttpTimeoutSeconds` | Таймаут запросов OIDC Discovery / JWKS (`5..120` сек). |
| `MetadataRefreshIntervalHours` | Интервал фонового обновления JWKS (`1..168` ч). |

---

## Как работает конвейер запроса

1. **`GoogleOpenIdAuthenticationHandler`** проверяет `Authorization: Bearer <token>`.
2. **`GoogleOpenIdTokenValidator`** валидирует подпись (по JWKS), `iss`, `aud`, `exp`, алгоритм (`RS256`/`ES256`) и наличие `sub`. При неверной подписи инициирует обновление JWKS.
3. **`GoogleOpenIdAccessAuthorizationHandler`** вызывает `GoogleOpenIdAccessEvaluator.Evaluate(identity, spreadsheetId)` и проверяет `email`, `email_verified`, `hd`, allowlist и `X-Spreadsheet-Id`.
4. **`GoogleOpenIdMiddleware`** помещает `GoogleOpenIdIdentity` в `IGoogleOpenIdContextAccessor` (`AsyncLocal`) и открывает `ILogger.BeginScope` с `GoogleSubject` и `GoogleEmail`.
5. При ошибке аутентификации или доступа возвращается RFC 7807 `ProblemDetails` через `IBernarpProblemDetailsWriter`.

---

## Структура модуля

```text
Bernarp.Sso.GoogleOpenId/
├── Authorization/
│   └── GoogleOpenIdAccessAuthorizationHandler.cs   # Политика доступа (email_verified, allowlist, hd, X-Spreadsheet-Id)
├── Configuration/
│   └── GoogleOpenIdOptionsValidator.cs             # Fail-fast валидация конфигурации на старте
├── Extensions/
│   └── BernarpGoogleOpenIdExtensions.cs            # AddBernarpGoogleOpenId(...) и UseBernarpGoogleOpenId()
├── Handlers/
│   └── GoogleOpenIdAuthenticationHandler.cs        # Схема Bearer, аудит 401/503, RFC 7807 Challenge/Forbid
├── Middlewares/
│   └── GoogleOpenIdMiddleware.cs                   # Заполнение AsyncLocal и ILogger.BeginScope
└── Services/
    ├── GoogleOpenIdAccessEvaluator.cs              # Lock-free FrozenSet snapshot политик с hot-reload
    ├── GoogleOpenIdContextAccessor.cs              # Хранилище идентичности на базе AsyncLocal
    └── GoogleOpenIdTokenValidator.cs               # Криптографическая проверка JWT по OIDC/JWKS
```

---

## Коды ошибок и HTTP-статусы

| Ситуация | HTTP статус | `FailureKind` |
| :--- | :---: | :--- |
| Отсутствует или пустой Bearer-токен | `401` | `MissingToken` |
| Некорректный заголовок `Authorization` | `401` | `MalformedAuthorizationHeader` |
| Неверная подпись / повреждённый JWT | `401` | `InvalidSignature` |
| Истёкший или ещё не активный токен | `401` | `TokenExpired` |
| Неверный `iss` или `aud` | `401` | `InvalidIssuer` / `InvalidAudience` |
| Нет `email`, не подтверждён `email_verified`, запрещён `hd` / аккаунт / таблица | `403` | `EmailMissing` / `EmailNotVerified` / `HostedDomainDenied` / `EmailNotAllowed` / `SpreadsheetNotAllowed` |
| Модуль отключён (`Enabled = false`) | `503` | `FeatureDisabled` |
| Недоступен OIDC Discovery / JWKS | `503` | `DiscoveryUnavailable` |
| Пустой `AllowedAudiences` в конфиге | `500` | `ConfigurationError` |
