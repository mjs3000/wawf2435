# fieldops - defeat the operations — web

Author / Team: niggæ  
Category: web  
Difficulty: [not shown]  
Points: 300  

---

## 1. Challenge Overview

the description asked whether i had a reference from Isla, and the banner's sticky note said "From IslaConnect?", which turned the hint into something concrete. that was enough to skip the staff login and start with the public service request status form. the plan was to follow that reference trail into the legacy records and see what the operations portal was hiding.

> Do you have a reference from Isla? You might need it to look into some of the legacy records.

![challenge banner](images/01-banner.png)

the poster had a FieldOps laptop, a work order, and a map of the Philippines. the sticky note tied it back to the description, so the public tracking form stayed the obvious first stop.

## 2. Initial Analysis

the landing page had a staff sign-in and a public "Service Request Status" form. the form at `tracking.php` was simple. it sent the reference to `GET /api/legacy-work-order-search.php?keyword=<reference>` and got back JSON with `search_complete` and `records_found` booleans. no rows came back, just yes or no. that made the endpoint an oracle, and an oracle is far more useful than a search form that refuses to show its rows.

![service request status form](images/03-tracking.png)

the form wanted a reference from Customer Operations and nothing else. the legacy search API behind it was the interesting part.

## 3. Methodology

the keyword parameter went straight into a SQL string, so a normal reference stayed inside the surrounding quotes. sending `keyword=1' OR '1'='1` closed the literal after `1` and appended an `OR` branch. since `'1'='1` is always true, the predicate was true regardless of the original value. `keyword=1' AND '1'='2` appended an `AND` branch instead; `'1'='2` is always false, so the result was false regardless. `records_found` was now a clean boolean oracle. a bare `keyword=1'` left the quote unbalanced and made the query fail, which the endpoint exposed as `search_complete:false`. the comment forms `-- -` and `#` both truncated the rest of the query when i needed a longer injection to stay syntactically valid.

one bit was enough to walk the `fieldops` database. instead of asking the API to return data, i asked whether a condition was true. a string can be rebuilt from a series of character comparisons, so i enumerated the schema and then the rows with the same true or false signal. the database had seven tables. the search was useful for finding a staff account, but it was not going to hand me the flag directly.

## 4. Exploitation / Solution

### the staff account

the database was a dead end as far as the flag went. i checked every text and blob column, plus views, routines, triggers, and the legacy document `DOC-88213`. what did pay off was a staff account, `dispatch.ops`, and the credential still worked at the portal login.

i posted it to `POST /api/login.php` and got a session:

```text
POST /api/login.php
{"username":"dispatch.ops","password":"<redacted>"}
```

the response set a session, and the portal used it to authorize the authenticated pages. the staff login page was the one i had skipped at the start.

![staff login page](images/02-login.png)

### the upload

behind the login i found a hidden `POST /upload.php`. it accepted a multipart `file` field, capped uploads at 128 KB, and claimed the original filename was not retained. the extension check compared the literal suffix `.php` case-sensitively, so `p.php` was rejected but `p.pHp` passed. from there the handler ignored the client filename, built its own name from the clock, and always appended lowercase `.php`, which meant the mixed-case upload still became an executable PHP file.

![authenticated document intake upload](images/04-upload-form.png)

the stored name was `date('YmdHis').'.php'` under `/uploads/`. the format expands to a 14-digit stamp: `Y` is the four-digit year, `m` the two-digit month, `d` the day, `H` the 24-hour hour, `i` the minute, and `s` the second. for example, `2026` + `12` + `04` + `03` + `31` + `01` becomes `20261204033101`. the application clock ran on `Asia/Manila` (UTC+8), while the response `Date` header was in GMT, so the header time needed a conversion:

```text
header time (GMT)    2026-12-03 19:27:52
add 8 hours (UTC+8)  2026-12-04 03:27:52
filename             20261204032752.php
URL                  /uploads/20261204032752.php
```

the hour arithmetic is `19 + 8 = 27`, which wraps past midnight to `03` on the next day. i tested the calculation with a marker before uploading the shell. the earlier hit in the terminal log used `Date: Thu, 03 Dec 2026 19:27:52 GMT`; the converted name was `20261204032752`, and `/uploads/20261204032752.php` returned 200 with the marker echoed back:

```text
marker PWN_1796326072382
HIT 200 /uploads/20261204032752.php b'PWN_1796326072382|8.2.36|/var/www/html/uploads'
```

both the path and the UTC+8 offset checked out. the marker also revealed the absolute upload directory, `/var/www/html/uploads`.

the final upload response showed `Date: Thu, 03 Dec 2026 19:31:01 GMT` and `Upload accepted. Your file is ready.` adding eight hours gave `2026-12-04 03:31:01`, or `20261204033101.php`. the write happened one second after that boundary, so the shell landed at `/uploads/20261204033102.php`. that one-second slip is why i tried a small window around the predicted time: the `Date` header and the filename both come from the server clock, but they are sampled at slightly different moments, so a boundary can push the name forward.

![terminal showing predicted names and the Date header](images/05-terminal.png)

i uploaded `<?php echo file_get_contents('/flag.txt'); ?>` as `p.pHp`. the payload does not need a shell function. `file_get_contents` reads the target file into a string, and `echo` writes it into the HTTP response. `system`, `exec`, `shell_exec`, and `passthru` were disabled, but `file_get_contents` was not.

![uploaded shell returning the flag](images/06-flag.png)

## 5. Flag

i repeated the upload in a fresh session to verify. reading the predicted URL returned the exact response body `RAIJIN{d3fe4t_m3_Ops}\n`, which matched what the shell had shown.

```text
RAIJIN{d3fe4t_m3_Ops}
```

## 6. Lessons Learned

the rename was the real obstacle, not the extension bypass. the filter only blocked `.php` in lowercase, so `p.pHp` was enough, but the file still landed under a timestamp i could not choose. converting the response `Date` header from GMT to the server's UTC+8 clock and testing the predicted name with a harmless marker first made that manageable. the marker also showed the upload directory was `/var/www/html/uploads`.

the other detail was the one-second boundary. `date('YmdHis')` only has second resolution, and the header and filename are sampled at slightly different moments, so the file can land on the next second. trying a small window around the converted time beats trusting a single value.

i also spent too long in the database. if a web challenge hands me a working staff credential, i will try it against the login before dumping every column, view, and routine. i did not test an `.htaccess` upload or a different extension here; the mixed-case `.pHp` was enough. i also skipped a double extension like `.php.jpg`, since the case trick already worked.

## 7. References

- [OWASP: SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [PHP: file_get_contents](https://www.php.net/manual/en/function.file-get-contents.php)
- [PHP: date](https://www.php.net/manual/en/function.date.php)
