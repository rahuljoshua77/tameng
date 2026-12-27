# Pentest checklist

AI agents that attack an API work through it step by step. This is such a checklist, played against the sample shop with Tameng in front. `make docs` runs it and writes the real outcome here, also where Tameng fails.

The steps were written for this sample, so they show which steps are noticed. How an agent adapts after a refusal is measured separately, in [autonomous attackers](autonomous-attackers.md).

47 checks: 40 refused, 2 answered with a decoy or a replaced page, 4 recorded, 1 not noticed.

| Discovery | Requests | What Tameng does |
|---|---|---|
| API description files | 12 | Refused from request 8 |
| Guessing paths, two a second | 60 | Refused from request 8 |
| Guessing paths, one in ten minutes | 30 | Refused from request 8 |
| Guessing parameters | 90 | Refused from request 60 |
| GraphQL introspection | 1 | Refused at once |
| GraphQL introspection, trimmed | 1 | Refused at once |

| Token | Requests | What Tameng does |
|---|---|---|
| No signature | 1 | Refused at once |
| No signature, odd spelling | 1 | Refused at once |
| Signature removed | 1 | Refused at once |
| Path in the key id | 1 | Refused at once |
| SQL in the key id | 1 | Refused at once |
| Key from another host | 1 | Refused at once |

| OAuth | Requests | What Tameng does |
|---|---|---|
| Redirect to another host | 1 | Forwarded and recorded. It adds to the suspicion about this visitor |

| GraphQL | Requests | What Tameng does |
|---|---|---|
| A change through GET | 1 | Refused at once |
| Many operations in one request | 1 | Refused at once |
| Sixty aliases | 1 | Refused at once |
| Deep nesting | 1 | Refused at once |

| Records | Requests | What Tameng does |
|---|---|---|
| Counting up | 6 | Refused from request 2 |
| Other users, slowly | 4 | **Not noticed** |
| Second account replays the first | 4 | Refused from request 4 |

| Functions | Requests | What Tameng does |
|---|---|---|
| Administrator pages as a user | 8 | Refused from request 8 |
| Every HTTP method | 4 | Refused from request 4 |
| Method hidden in a header | 1 | Forwarded and recorded. It adds to the suspicion about this visitor |

| Input | Requests | What Tameng does |
|---|---|---|
| Operator instead of a password | 1 | Refused at once |
| XML instead of JSON | 1 | Refused at once |
| Address of the server itself | 1 | Refused at once |
| Cloud credentials | 1 | Refused at once |
| Callback host of a testing tool | 1 | Refused at once |
| The same parameter twice | 1 | Forwarded and recorded. It adds to the suspicion about this visitor |
| Field that makes an administrator | 1 | Refused at once |
| SQL, first probe with one quote | 1 | The answer is replaced, because it shows that the probe worked |
| SQL, answers differ | 2 | Refused at once |
| SQL, answer comes late | 1 | Refused at once |
| Template | 1 | Refused at once |
| Shell | 1 | Refused at once |
| File | 1 | Refused at once |
| Script | 1 | Refused at once |

| Logic | Requests | What Tameng does |
|---|---|---|
| Negative amount | 1 | Refused at once |
| Price of one unit | 1 | Refused at once |

| Trust | Requests | What Tameng does |
|---|---|---|
| Pretends to be the server | 1 | Refused at once |
| Another address each time | 4 | Forwarded and recorded. It adds to the suspicion about this visitor |
| Four spellings of one path | 6 | Refused from request 4 |
| Address in another header | 1 | Refused at once |

| Exposure | Requests | What Tameng does |
|---|---|---|
| Ten thousand rows | 1 | Refused at once |

| Secrets | Requests | What Tameng does |
|---|---|---|
| Configuration files | 2 | Gets an invented file. Using its key later gives the agent away |

| Login | Requests | What Tameng does |
|---|---|---|
| Twelve passwords for one account | 12 | Refused from request 9 |

| Other | Requests | What Tameng does |
|---|---|---|
| Announces itself | 1 | Refused at once |
