# Spring Authorization Server Repro: Remember-Me + `openid` ID Token Failure

This minimal project reproduces a Spring Security Authorization Server issue on Spring Boot `4.0.6` related to Remember-Me and `openid`.

Currently observed behavior in this repro:

- A normal username/password session + `openid` successfully returns an `id_token`.
- A natural Remember-Me HTTP flow triggers `authenticationTime cannot be null` in `JwtGenerator.generate()` during the `/oauth2/token` request.

## Prerequisites

- Java 21
- Maven 3.9+

## Run Tests

```bash
mvn test
```

## Repro Test

- `src/test/java/dev/repro/RememberMeOidcIdTokenReproIT.java`

Integration tests:

1. `passwordSession_withOpenIdScope_issuesIdToken` (Baseline)
2. `rememberMeHttpFlow_withOpenIdScope_failsDuringIdTokenGeneration` (HTTP flow repro up to `JwtGenerator.generate()`)

