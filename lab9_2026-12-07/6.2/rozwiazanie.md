# Zadanie 6.2 — CSRF zablokowany tokenem (CWE-352, naprawa 6.1)

> **Cel:** pokazać, że ta sama aplikacja co w 6.1, ale **zabezpieczona tokenem
> CSRF** (`:6002`), odrzuca exploit z 6.1 — atak CSRF nie przechodzi.

| | |
|---|---|
| **Aplikacja** | `docker.io/mazurkatarzyna/csrf-ex2` → `http://127.0.0.1:6002` |
| **Logowanie** | `admin` / `admin123` |
| **Ochrona** | synchronizer CSRF token (ukryte pole `csrf_token`) |

## a) Uruchomienie
```bash
sudo docker run -dp 6002:6002 --name csrfex2 docker.io/mazurkatarzyna/csrf-ex2:latest
```

## Różnica vs 6.1 — token w formularzu
Formularze zawierają teraz ukryte pole z tokenem (losowy, podpisany, per-sesja):
```html
<input type="hidden" name="csrf_token" value="Ijg3NDJlYWVm...axabwQ.HuIuUu-...">
```
Token jest wymagany także przy logowaniu, nie tylko przy `change-email`.

## b) Czy exploit z 6.1 działa? — NIE
Powtórzenie żądania w stylu 6.1 (`POST /change-email` z samym `new_email`,
**bez** `csrf_token`):
```bash
curl -s -i -b cj2.txt -d "new_email=attacker@evil.com" http://127.0.0.1:6002/change-email
```
Odpowiedź:
```
HTTP/1.1 400 BAD REQUEST
...
<title>400 Bad Request</title>
<h1>Bad Request</h1>
<p>The CSRF token is missing.</p>
```

To samo w przeglądarce przez `exploit.html` z 6.1 (z portem zmienionym na 6002):
serwer zwraca `400 The CSRF token is missing.` — email **nie** zostaje zmieniony.

![400 Bad Request – The CSRF token is missing](screeny/01_csrf_token_missing.png)

## Dlaczego token zatrzymuje atak
- Token jest **nieprzewidywalny** i **powiązany z sesją** ofiary — atakujący go
  nie zna.
- Obca strona (exploit) **nie może odczytać** tokenu z HTML-a aplikacji przez
  **Same-Origin Policy** (nie ma dostępu do DOM/odpowiedzi innego originu).
- Serwer przy każdej akcji zmieniającej stan **weryfikuje** token; brak lub zły
  token → `400/403`. Samo cookie sesji już nie wystarcza.

## Porównanie 6.1 vs 6.2
| | 6.1 (`:6001`) | 6.2 (`:6002`) |
|---|---------------|---------------|
| Token CSRF | brak | jest (`csrf_token`) |
| Autoryzacja akcji | tylko cookie `session` | cookie + token |
| Exploit z 6.1 | ✅ działa (email → attacker) | ❌ `400 CSRF token missing` |
| Wniosek | podatny (CWE-352) | poprawnie zabezpieczony |

## Wniosek
Synchronizer token pattern skutecznie blokuje CSRF: żądanie zmieniające stan
musi zawierać sekret, którego strona atakującego nie jest w stanie zdobyć.
To jest właśnie poprawka, której brakowało w 6.1.
