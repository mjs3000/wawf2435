# isla connect — web

Author / Team: niggæ  
Category: web  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

> IslaConnect is an online customer portal for managing internet service requests, account details, and service records.
>
> Explore the platform and its available features.

the thing that started everything was in [app.js](app.js): the same request could be reached through three different identifiers. the portal had public service pages, announcements, a help center, and customer requests behind a login, and the flag was hiding in one of those request records.

![IslaConnect customer portal homepage](portal-home.png)

the challenge page showed ruur as the author and 100 points.

## 2. Initial Analysis

[index.html](index.html) laid out the views and forms. [app.js](app.js) showed that a request was addressed by three different identifiers:

```text
/api/tracking/<reference_no>
/api/requests/<id>
/api/service-records/<service_key>
```

the tracker took the human-readable reference number, the request detail view took an internal id, and the service record took a key that was already present in the request data. the click handler fetched request details by `data-app-id` and service details by `data-service-record`:

```js
api('/api/requests/'+appDetail.dataset.appId)
api('/api/service-records/'+proc.dataset.serviceRecord)
```

that split mattered because the identifiers behave differently. a customer is expected to know the reference number, and the tracker is the route that should enforce ownership.

the request id is sequential, so one known id gives you its neighbors. the service key is an opaque UUID, which means it cannot be guessed and has to leak from another response. if the detail handlers accepted those values without comparing the object owner to the session user, the client would be the only thing keeping customers apart.

## 3. Methodology

i started with my signed-in session and read the api responses by hand. `GET /api/auth/me` identified the account as `Juan Test`, `id` 101. `GET /api/dashboard` and `GET /api/requests` showed one request:

```json
{
  "id": "00000352",
  "reference_no": "IC-250200",
  "applicant_name": "Juan Test",
  "status": "For Verification"
}
```

the id `00000352` is an 8-digit zero-padded decimal. if the backend renders a numeric key with `sprintf("%08d", n)`, the neighbors are `00000351`, `00000350`, and so on. one known id turns into a cheap walk.

the reference `IC-250200` is a separate display value. the service key is different again: `95c869de-78b7-4419-97ab-f4aa5bd02915` is a UUIDv4, with the `4` in the third group marking the version and the `9` in the fourth group marking the variant. strip the 4 version bits and 2 variant bits and 122 random bits remain, so guessing it is not practical. any key i obtained had to come from a request response.

`GET /api/notifications` returned `{ "notifications": [] }`. `GET /api/tracking/IC-250200` returned my request with service_key `95c869de-78b7-4419-97ab-f4aa5bd02915`, so i fetched that record with `GET /api/service-records/95c869de-78b7-4419-97ab-f4aa5bd02915`.

the ui toast only reads `processing_record.current_step` and `processing_record.remarks`, so i went straight to the raw json. my own record contained:

```json
"internal_notes": "Internal service record."
```

a placeholder, but it confirmed the service record held free-text internals. the tracking response had already handed me the key. now the question was whether the service-record route checked ownership at all.

## 4. Exploitation / Solution

i tried the id next to mine first. `GET /api/requests/00000351` returned Sofia Castillo 4's request even though i was signed in as Juan Test. the handler looked up the id and returned the record without ever comparing its owner to the session. the behavior matched this pseudo-code:

```text
track(ref, user):   req = lookup_by_reference(ref)
                    return req if req.owner_id == user.id else "No request matched that reference number."
detail(id, user):   return lookup_by_id(id)          # no owner check
record(key, user):  return lookup_by_key(key)        # no owner check
```

the tracker route applied the ownership predicate; the other two did not. route-level authorization is not inherited, so each handler has to enforce it.

the service_key linked the two objects. a request record carried the key, and the service-record handler looked the key up directly, so the chain was `reference -> request record -> service_key -> service record`. the tracker only gave me the first hop, and only for my own reference. the request detail route handed over the whole record for any id.

then came the walk. the full space of 8-digit ids is `10^8` values, but the ids were issued densely and my own id gave a useful upper bound. i only needed `n = 1..352`, formatted as `sprintf("%08d", n)`, which is 352 requests. i checked the request objects first, expecting the flag there. none contained `RAIJIN{`, but every response included a `service_key`.

so the next pass was at most 352 service-record lookups, one per key. i fetched `GET /api/service-records/<service_key>` for each key. one record contained the flag. it belonged to request `00000255`, reference `IC-260506`, applicant `Mark Villanueva 3`:

```text
23f3ecca-bddf-4c32-a206-071989de8b6a
```

request 255 came before the upper bound of 352, so the pass found the record inside the range i checked.

the tracker still refused that reference:

```json
{ "error": "No request matched that reference number." }
```

one route blocked that object. another returned it anyway. the tracker had the check; the direct request and service-record handlers did not.

## 5. Flag

i pulled the service record for `23f3ecca-bddf-4c32-a206-071989de8b6a` directly. the flag was in the `internal_notes` field, not in the `processing_record` fields the ui toast displayed:

```json
"internal_notes": "Escalation review: RAIJIN{749e0e45-e3da-4e93-96a9-ed80ec04eea6}"
```

that matches the challenge's `RAIJIN{...}` format. the raw json from the service-record endpoint was the verification.

```text
RAIJIN{749e0e45-e3da-4e93-96a9-ed80ec04eea6}
```

## 6. Lessons Learned

i would read the client code as an access-control map sooner. [app.js](app.js) named every object route, including the two the ui only called with my own identifiers. the tracker looked protected because it rejected another user's reference, but that check lived in one handler. its siblings accepted the same object ids without the owner predicate.

the id format was the second pitfall. an 8-digit zero-padded sequence looks harmless, but it turns one known id into a 352-value candidate list, and each request object leaked the service key for its record. the service key was a UUIDv4 and effectively unguessable, yet that did not matter because the request response supplied it.

i tested the tracking route with `IC-260506` and got the generic `No request matched that reference number.` response, while the direct routes returned the record. i never tested whether the service-record route also accepted writes, so that remains untested.

## 7. References

- [PortSwigger: insecure direct object references](https://portswigger.net/web-security/access-control/idor)
