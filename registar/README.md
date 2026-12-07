# registrar — Web

Author / Team: niggæ  
Category: Web  
Difficulty: [not shown]  
Points: 150  

---

## 1. Challenge Overview

> A local college recently launched an online portal for their Office of the Registrar. Students can request official documents and track their status online, while staff manage requests through an admin panel.

![the registrar portal banner](Registrar_Portal_Office_Desk.png)

`Powered by NMC RegPortal v1.4` was the footer that eventually broke this one open. before that, the registrar portal looked ordinary: a public tracking form, a forgot-code lookup, and a staff panel. the description came with no files, so the running app had to carry the solve, and that footer led to a matching source tree with the flag.

## 2. Initial Analysis

`REG-2025-0041` was printed on the tracking form as the example code, so that was the first lookup i tried. i set `BASE` to the portal root and sent:

```bash
curl -s "$BASE/?q=REG-2025-0041"
```

the response came back with a full request record, and the `Registrar Note` in it read like internal staff text:

```text
Applicant:        Santos, Mark Angelo R.
Student ID:       2021-00042
Document:         Transcript of Records ×2
Registrar Note:   Released on April 15. Two (2) sealed copies issued. OR #2025-0891.
```

![the public portal with the tracking form and forgot-code link](images/portal-home.png)

the leak was real, but the note itself was routine. the forgot-code form looked more promising. it took a student ID or surname and returned every matching tracking code, so `Testerson` handed me five: `REG-2026-1231`, `REG-2026-2771`, `REG-2026-5381`, `REG-2026-8261`, and `REG-2026-9999`.

i used those plus a sweep of the `REG-2025-*` and `REG-2026-*` ranges to pull the `Registrar Note` from every tracking page i could reach. the dump was ordinary pickup and release text, for example:

```text
REG-2025-0042 | ready | Reyes, Maria Carla D. | 2022-00018 | Certificate of Enrollment ×1 | Ready for pickup at Window 3. Bring valid ID and OR.
```

none of the notes held the flag.

the next useful signal came from breaking the input. passing an array where the code expected a string produced a full PHP stack trace:

```text
GET /?q[]=x
Fatal error:  Uncaught TypeError: trim(): Argument #1 ($string) must be of type string, array given in /var/www/html/index.php:12
```

that is a PHP 8 type error: `trim()` got `$_GET['q']` as an array, not a string. with `display_errors` on, the uncaught `TypeError` printed the document root and line number. array probes on the other forms leaked `staff/login.php:22`, `forgot-code.php:19`, and `apply.php:35`. useful for mapping the code, but not the flag.

the obvious injection points were next. a quote in the tracking lookup returned `No request found`, and the forgot-code quote probe came back as a normal results page with no SQL error. the staff login returned `Incorrect username or password`, and the `SLEEP(2.5)` timing probes never added the expected delay, so there was no time-based injection either. a stored xss probe produced only one empty request from `curl/8.23.0`, so no staff browser produced a callback. wrong doors, all of them.

## 3. Methodology

every page ended with the same footer. that string was distinctive enough to search, and a public source tree with a matching `registrar/` app had the same routes, markup, and footer. the forms had not paid off, so i switched to reading the code.

that changed the question. instead of hunting for a bug in the public pages, i could see exactly what the app queried. the tracking page uses a prepared statement against one table:

```php
$stmt = $conn->prepare(
    'SELECT * FROM document_requests WHERE tracking_code = ?'
);
$stmt->bind_param('s', $q);
```

`bind_param('s', $q)` sends the code as a string, so a quote stays inside the value and cannot break out of the query. that explains the `No request found` response instead of a SQL error. the forgot-code queries are prepared too. a surname search builds `$like = '%' . $surname . '%'` and binds that string, so a quote is just a character in the `LIKE` pattern, not a query delimiter.

the live `REG-2025-0041` row matched the seed row on every field shown: same applicant, student ID, document type, copy count, status, dates, and note. the seed data and the live app were clearly the same build.

there was also an `internal_notes` table that no page references. i checked the tree:

```text
$ grep -rn internal_notes registrar/
registrar/sql/schema.sql:86:CREATE TABLE internal_notes (
registrar/sql/seed.sql:107:INSERT INTO internal_notes (author, category, note) VALUES
```

only the schema and seed files mention it. that explained the dead ends. the tracking and forgot-code pages only read `document_requests`, so enumerating codes could never reach a table the UI never selects.

## 4. Exploitation / Solution

the table that turned up in the grep was small:

```sql
CREATE TABLE internal_notes (
    id       INT AUTO_INCREMENT PRIMARY KEY,
    author   VARCHAR(50),
    category VARCHAR(50),
    note     TEXT
);
```

`registrar/sql/seed.sql` loaded a short audit trail into it, and the last row was an `admin` entry with category `audit`. its `note` was the flag. the public tracking query only touches `document_requests`, and the grep showed no other reference to `internal_notes`, so neither public form could reach the row.

there was one route in the source that could reach the table, and it was staff-only. `staff/search.php` checks a blocklist before it concatenates the search term:

```php
$blocked = [' union ', ' sleep', ' benchmark',
            ' outfile', ' load_file', 'information_schema'];
$lower_q = strtolower($q);
foreach ($blocked as $kw) {
    if (strpos($lower_q, $kw) !== false) {
        $is_blocked = true;
        break;
    }
}
...
$sql = "SELECT * FROM students WHERE student_id = '$q' OR surname LIKE '%$q%' OR given_name LIKE '%$q%' ORDER BY surname ASC";
```

the check is a case-insensitive substring test because `strtolower` runs before `strpos`. the `union` entry is `' union '`, with a space before and after the word. a term such as `union/**/select` has `union` followed by `/`, so the trailing-space substring is absent and the filter passes. MySQL treats `/**/` as a comment that also separates tokens, so the parser still sees `UNION SELECT`. that was the bypass.

the query concatenates `$q` three times, but the first occurrence sits inside a string literal: `student_id = '$q'`. starting the payload with `1'` closes that literal and injects the union, and a trailing `-- -` comments out the rest of the line, including the second and third `$q` copies and the `ORDER BY`. the comment needs a space after the two dashes, which `-- -` supplies.

the union also has to match the first select's column count. `students` has 11 columns:

```text
id, student_id, surname, given_name, middle_name, email,
course, year_level, section, status, created_at
```

`internal_notes` has 4, so selecting all four would leave `11 - 4 = 7` padding positions. the page renders `student_id`, `surname`, `given_name`, `course`, and `status`, so the `note` value had to land in one of those columns. the third position is `surname`, which worked. in the payload below i only need `note`, so the other ten positions are literals chosen to fit the `students` columns: `1` for `id`, `2` for `student_id`, `'x'` for the text fields, `1` for `year_level`, `'enrolled'` for the `status` enum, and `null` for `created_at`.

```sql
1' union/**/select 1,2,note,'x','x','x','x',1,'x','enrolled',null from internal_notes-- -
```

the 10th position is the `status` column, an `ENUM('enrolled','active','inactive','leave')`, so `'enrolled'` is valid. the 11th is `NULL` for the timestamp. i never sent this payload to the live staff page. the staff pages call `require_staff()` and redirect to `/staff/login.php` without a session, and my login attempt failed. the source tree's `deploy.sh` also printed seeded staff logins, but i left them alone, so that route stayed untested. the flag was already in the seed data, so the live union was not needed.

the stored xss idea made sense once i had the source too. the public `index.php` wraps applicant fields in `htmlspecialchars()`, so a payload in `surname` is escaped on the tracking page. `staff/view_request.php` renders the `purpose` field without `htmlspecialchars()`, a real raw sink for a staff session. my probe put the payload in `purpose`, but the webhook log showed only one empty request from `curl/8.23.0`, so the staff view never produced a callback.

## 5. Flag

the flag was sitting in the last row of the `internal_notes` seed data, the `admin` audit entry. the row read `('admin', 'audit', 'flag{exf1l_m3_f0r_r1gths}')`. i pulled it from `registrar/sql/seed.sql` and kept it exactly as it appeared, including the lowercase `flag{}` wrapper.

```text
flag{exf1l_m3_f0r_r1gths}
```

## 6. Lessons Learned

the trap was treating the exposed `Registrar Note` as the likely flag just because it was a staff field. the tracking page only selects from `document_requests`, and the flag was in `internal_notes`, a table the UI never selected. next time i would check what each page actually selects before burning time on tracking codes.

the better lead was the app fingerprint. the `Powered by NMC RegPortal v1.4` footer was distinctive enough to find the source tree, and the source answered what the black-box probes could not.

i tested quote and timing injection on the public forms, a stored xss payload in `purpose`, and a normal staff login. the prepared statements held, the webhook log showed only one empty request from `curl/8.23.0`, and the login failed. the staff search union stayed source-only because the login gate blocked live testing, and the 11-versus-4 column mismatch was just a payload construction detail. the `deploy.sh` staff logins were another route i did not use.

## 7. References

- [curl](https://curl.se/) for the HTTP probes
- [PHP: strpos](https://www.php.net/manual/en/function.strpos.php) for the blocklist behavior
- [MySQL: UNION](https://dev.mysql.com/doc/refman/8.0/en/union.html) for the column-count rule
- [MySQL: comments](https://dev.mysql.com/doc/refman/8.0/en/comments.html) for `/**/` and `--`
