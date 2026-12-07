# village connect — web

Author / Team: niggæ  
Category: web  
Difficulty: [not shown]  
Points: 150  

---

## 1. Challenge Overview

the permit search matched every row when i typed a single `%`. that is not how a normal search behaves, so the portal had my attention.

VillageConnect is a municipal services portal. the description promised hidden flaws and exposed information, and the flag was on the admin side of the site.

> A municipal services portal with hidden flaws waiting to be discovered. Explore its features, investigate exposed information, and uncover weaknesses in the system. Every detail matters as you work your way through the challenge.

![VillageConnect municipal services portal](images/VillageConnect_Municipal_Portal.png)

the public site had a permit search, announcements, and a helpdesk contact. the search was the only feature that took free-form input, which made it the obvious place to start.

![public home page](images/01-home.png)

## 2. Initial Analysis

nine rows came back for `%`, and nothing for a term like `zzzznotfound`.

![permit search returning nine rows for a percent wildcard](images/03-search-sqli.png)

in SQL, `%` is the wildcard for any sequence of characters in a `LIKE` predicate. a search for `%` therefore matches every row, while a normal term matches none. that gap in the result count confirmed that my parameter was being placed into the query rather than filtered in the application.

the announcements page had a helpdesk recovery notice about a legacy convention from pre-sso onboarding. it described the general pattern, but i still needed an account before it could help.

![public announcements with the helpdesk recovery notice](images/02-announcements.png)

## 3. Methodology

confirm the injection, count the columns, then use a `UNION` to read the account registry. that was the plan. a union only works when both selects return the same number of compatible columns, so the column count came first. if a resident password hash cracked, i could log in and look for a route to the admin side. the recovery notice suggested an older account might be the way in.

## 4. Exploitation / Solution

### the permit search

i started with quotes and ordering.

```text
/search.php?q=%                  -> Results (9)
/search.php?q=' OR 1=1-- -       -> Results (9)
/search.php?q=zzzznotfound       -> Results (0)
```

`' OR 1=1-- -` closes the string literal, makes the `WHERE` clause true for every row, and comments out the rest of the query. the space after `--` matters in MySQL. then `ORDER BY 6` returned `Unknown column '6' in 'ORDER BY'`. since `ORDER BY` takes a column index, a failure at 6 means the select list has only five columns.

a direct five-column `UNION SELECT` was blocked by a waf with `Input validation policy rejected the search request`. the filter was matching the literal keyword, not parsing the SQL. `/**/` is a comment to the database but still separates the tokens, so `UNION/**/SELECT` passed the filter and the database read it as `UNION SELECT`:

```text
/search.php?q=%' UNION/**/SELECT id,full_name,email,department,secret_value FROM access_registry-- -
```

the payload began with `%'` so the original `LIKE` pattern still matched every permit before the quote closed the string. i enumerated the schema and found `access_registry`, which had five usable fields: `id`, `full_name`, `email`, `department`, and `secret_value`. the five-column union returned 14 rows: the nine public permits plus five registry rows. the page kept the permit table's fixed headings, so the registry values landed under headings that did not describe them. the numeric id sat under `Applicant`, the full name under `Permit Type`, the md5 digest under `Date Filed`, the department under `Reference`, and the email under `Status`. that is why the dump looked scrambled.

![union dump with five access_registry rows](images/04-union-dump.png)

### cracking a resident hash

the registry stored unsalted md5 digests. md5 is a fast 128-bit hash, and without a salt, checking a candidate is just computing `md5(candidate)` and comparing it directly to the stored digest. the `mtorres` row was `6b1628b016dff46e6fa35684be6acc96`; a wordlist run found a candidate that hashed to that value, which gave me the `mtorres` account.

![VillageConnect login form](images/05-login.png)

![resident dashboard for mtorres](images/06-resident-dashboard.png)

### the profile idor

the profile page accepted a reference id, `profile.php?ref=VC-PROF-0001`. the server fetched the record by that value without checking that the signed-in user owned it. changing the reference from my own profile to Sarah Mitchell's returned her record, including the admin access tier.

![profile idor showing Sarah Mitchell's admin profile and recovery note](images/07-profile-idor.png)

her internal note said the account had been restored during march onboarding after the CivicDesk migration, with temporary access issued by Helpdesk and rotation still pending. the public recovery notice described the legacy convention: the service or migration phrase, a separator, and the current year. the note supplied the missing phrase, `CivicDesk`.

both halves were now on the table:

```text
candidate = migration_phrase + "!" + current_year
```

the separator that produced the stored digest was `!`, and the current year was 2026:

```text
md5(candidate) = 9a71cfd8e5e86bfbf593df655f0ae235
```

that was the admin hash from the union dump, so i used the candidate to sign in as `smitchell`. after login, service desk ticket VC-1051 confirmed the exact convention, including the `team#project|year` form for multi-part labels. ticket VC-1021 confirmed the search still used dynamic SQL, which matched the injection path.

![admin service desk ticket VC-1051 with the recovery convention and VC-1021 with the dynamic sql note](images/09-tickets.png)

### the admin dashboard

the admin dashboard rendered the flag after the recovery login.

![admin dashboard showing the flag](images/08-admin-dashboard-flag.png)

## 5. Flag

there it was on the admin dashboard, right after the recovery login. as a sanity check, the ASCII bytes of the flag are `52 41 49 4a 49 4e 7b 53 51 4c 31 5f 31 64 30 72 7d`: `0x52` is `R`, `0x41` is `A`, and `0x7d` is `}`. decoding them gives the same string.

```text
RAIJIN{SQL1_1d0r}
```

## 6. Lessons Learned

the wildcard is the first thing i would try next time. if a search returns every row for `%` and none for a normal term, the parameter is probably in a `LIKE` predicate and worth testing with a quote. `ORDER BY` is a quick way to get the column count, and a failure at index 6 tells you the query has five columns.

the waf lesson stuck too: a block on `UNION SELECT` does not mean the injection is dead. the filter was checking the literal string, so `UNION/**/SELECT` was enough. i tested the direct union first and got the validation message, then tried the comment trick and it worked.

the recovery clue beat a bigger wordlist. the resident hash cracked, but the admin hash did not, and the note plus ticket gave me a deterministic candidate instead of a brute-force problem. i would read public notices early and look for internal tickets as soon as a page exposes them. i also read `config.php.bak` and `dashboard.php.bak` and saw a dev surface, but i did not need it for the flag; that path is untested for a full solve.

## 7. References

- [VillageConnect challenge page](https://raijin-ctf-2026.online/challenges#VillageConnect-103)
- [OWASP: SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [PortSwigger: SQL injection UNION attacks](https://portswigger.net/web-security/sql-injection/union-attacks)
- [PortSwigger: Insecure direct object references](https://portswigger.net/web-security/access-control/idor)
