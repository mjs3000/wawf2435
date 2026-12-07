# mga tala ni san isidro — cloud

Author / Team: niggæ  
Category: cloud  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

the small print at the bottom of the public records page is what moved this solve. it hinted that archived material might sit outside the current index, which turned a records-browsing challenge into a bucket-listing one. mga tala ni san isidro was a cloud challenge about a records migration at the San Isidro Community Information Desk. `challenge.png` had the title, 100 points, and the author ruur, and the description was short:

> The San Isidro Community Information Desk recently completed a records migration. Some materials are available through its online services.
>
> Review the available information and recover the required record.

the task was to find which migrated record was the approved one and recover it. the public records page looked like the obvious source, but the wording suggested the migration had left material somewhere else.

## 2. Initial Analysis

the home page notice said the records migration was complete and pointed at `records.html`, so i followed it. the page listed public records, but the fine print at the bottom changed my plan:

> Some archived materials may be retained separately from the current public index.

that sentence drew a line between the visible table and a separate archive. i stopped reading rows and looked at how the page loaded its data instead.

viewing the source showed the page pulled in `assets/app.js`. the storage settings were sitting in plain sight:

```js
recordsBucket: "sanisidro-community-records",
recordsIndex: "README.txt",
recordsRegion: "ap-southeast-1",
recordsEndpoint: origin
```

the names were enough to map the layout. `recordsBucket` was the bucket, `recordsIndex` was the object used as the archive index, and `recordsRegion` put it in `ap-southeast-1`. `recordsEndpoint: origin` meant the bucket lived on the same scheme, host, and port as the page, so there was no separate cloud host to find.

the key detail was that these were object keys, not real directories. in an object store the full key is the name, and the `/` characters are only separators used for prefix listings. that also explained how the public table could be incomplete: the page used `README.txt` as its index, while the bucket itself could hold keys outside that index. a root listing was the next check.

## 3. Methodology

i listed the bucket root from the same origin. six keys came back:

```text
README.txt
archive/exports/2024/final-record.txt
archive/exports/old-export.txt
archive/meetings/meeting-minutes.txt
public/fiesta-program-2024.txt
public/supplier-list.csv
```

the listing had no delimiter, so it was a flat scan and the nested-looking keys appeared without walking a directory tree. that is how `archive/exports/2024/final-record.txt` became visible even though the public index never mentioned it.

`README.txt` turned out to be the archive index, which confirmed this bucket was the migrated store. the useful keys sat under `archive/exports/`, so i compared the two exports. `archive/exports/old-export.txt` was marked superseded. `archive/meetings/meeting-minutes.txt` said duplicate drafts were not approved and pointed the custodian at the year-end export directory. that left `archive/exports/2024/final-record.txt` as the candidate:

```text
archive/exports/old-export.txt          superseded
archive/exports/2024/final-record.txt   approved year-end record
```

the two keys shared the `archive/exports/` prefix. one was a bare old export, the other sat under a `2024/` segment with a `final-record.txt` name. since the minutes pointed at the year-end directory, the `2024` key was the one to open.

none of this was a cryptographic attack. it was an access-control and metadata problem. the bucket exposed its keys, and the record's own status fields had to settle which key was authoritative.

## 4. Exploitation / Solution

i opened `archive/exports/2024/final-record.txt` and got an approval header right at the top:

```text
SAN ISIDRO COMMUNITY ARCHIVE
YEAR-END RECORD — APPROVED
Reference: SI-ARCH-2024-009
Status: Final
```

`APPROVED` and `Status: Final` were both there, and the `2024` path lined up with the year-end directory the minutes named. the body under the header had the flag.

put together, the trail was the migration notice, `records.html`, the `assets/app.js` configuration, the bucket root listing, the archive index, the meeting minutes, and finally the approved year-end record. the root listing worked from the page's origin because the bucket had been left listable. that was the flaw: the public page showed a curated index, but the object store handed every key to anyone who knew where to look.

## 5. Flag

the flag was in the body of `archive/exports/2024/final-record.txt`. the superseded `old-export.txt` was not the approved record. what convinced me was the `Status: Final` line and the approved year-end path.

```text
RAIJIN{8cf88cde-7627-4ce7-886d-8df9fc71368f}
```

## 6. Lessons Learned

the small print ended up being the real hint. the visible records page looked complete, and the client-side config was one view-source away. next time i would open `assets/app.js` before treating any public index as the whole store.

`old-export.txt` was the trap. it sat in the same export prefix, so it was tempting, but its superseded status and the meeting minutes ruled it out. checking the status and the approval path first is faster than guessing from the filename.

browser view-source and developer tools were all i used, so there was no special tooling. i did not test a prefix-only listing or direct key guessing. if the root listing had been blocked, fetching the `README.txt` index and following the prefixes it named would have been the next check. that alternative is untested here.

## 7. References

- [MDN: What are browser developer tools?](https://developer.mozilla.org/en-US/docs/Learn/Common_questions/Tools_and_setup/What_are_browser_developer_tools)
