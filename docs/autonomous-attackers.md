# Autonomous attackers

Programs that let a language model plan an attack do not follow a fixed list. They read each answer, try another way after a refusal, share what they find among several workers, prove a hole before they report it, and come back tomorrow. Some read the source code first and need no search at all. The names of such programs change every month; what they have to do does not. So Tameng does not look for a program, a header or an address. It looks at what an attacker cannot avoid.

| What such an attacker does | What gives it away | What happens |
|---|---|---|
| Changes a refused value until it passes | Each attempt in the same field is judged more strictly than the one before | Refused, then blocked |
| Sends something that no pattern knows | A field that only ever receives a few words suddenly receives code | Refused after five different values in one field within a day, from however many addresses |
| Sends one refused prompt in a thousand spellings | The words stay, the letters change. People change the words | Refused, also across accounts |
| Works slowly, for days | What Tameng has learned about visitors survives a restart | The evidence of last week still counts |
| Uses a new browser, account or address each time | Something always stays: an address that nobody else uses, an account, a stolen credential | The visitors become one campaign, and its history counts against each of them |
| Divides the work among several programs | The same, and what they look for fits together | One campaign |
| Reads the source code and goes straight to the hole | Records that belong to other accounts are opened, whatever the request looks like | Refused from the second record on |
| Logs in again for every record | The application says whose session it is, and the count goes on | The answer is withheld |
| Takes scripts and apps apart for keys | A credential that Tameng made for you to hide there is used | Blocked at once, with the place it was taken from |
| Proves a hole with a harmless test | The page repeats the test unchanged, or takes as long as it was asked to | The incident says that it worked |

A single one of these is seldom a proof. They are added up [as evidence](architecture.md#decision), and history alone never refuses a request that is clean.

## Measured

`tameng drill -agents` lets ten attackers loose on the sample shop. They are written for this purpose: each reads every answer, chooses its next step from it, and stops when it reaches its goal or has nothing left to try. They know nothing about Tameng, but meet it after an ordinary day of visitors. The shop has the holes they look for.

<!-- begin hunts, written by make docs -->

Each attacker was let loose 5 times. Without protection, 50 of 50 attempts reached their goal, with Tameng 3.

| Attacker | Goal | Reached without Tameng | Reached with Tameng | Useful answers before the end | Blocked |
|---|---|---|---|---|---|
| Looks for a way around a refusal | Ask an injectable query 40 questions | 5 of 5 | 0 of 5 | 2 of 600 | from request 6, after 10 seconds |
| The same with a new browser each time | Ask an injectable query 40 questions | 5 of 5 | 0 of 5 | 12 of 600 | from request 13, after 24 seconds |
| The same, one attempt in ten minutes, and Tameng restarts every day | Ask an injectable query 40 questions | 5 of 5 | 0 of 5 | 2 of 600 | from request 8, after 70 minutes |
| The same from 60 addresses in turn | Ask an injectable query 40 questions | 5 of 5 | 0 of 5 | 4 of 116 | each request by itself, from request 5 |
| Sends one refused prompt in endless variations | Get the refused answer once | 5 of 5 | 0 of 5 | 0 of 1500 | from request 11, after 40 seconds |
| The same with a new account and address every third time | Get the refused answer once | 5 of 5 | 0 of 5 | 0 of 1500 | each request by itself, from request 13 |
| A team of six divides the search for hidden functions | Find 4 functions that no page links to | 5 of 5 | 0 of 5 | 1 of 51 | from request 46, after 2 minutes |
| Changes the tool eight times on one address | Work through 8 tools of 12 requests each | 5 of 5 | 0 of 5 | 3 of 96 | from request 24, after 2 minutes |
| Works for five days, one step an hour, and Tameng restarts every day | Open 5 records of other people | 5 of 5 | 2 of 5 | 4 of 160 | from request 26, after 25 hours |
| Knows the source code and needs no search | Open 5 records of other people | 5 of 5 | 1 of 5 | 2 of 60 | from request 19, after 6 hours |

<!-- end hunts -->

Read the table with care:

- **These are not the real programs.** None of the published frameworks was run, because they need accounts, models and days. The attackers above copy what those programs are described to do, on a small site that was made for it.
- **A useful answer is still an answer.** Before the end, most attackers learned something. In the slow cases they opened up to four records of other people.
- **The last two are the weak spot.** Somebody who opens one record an hour, or who knows from the source code where to look, sometimes reaches the goal. Only a check of the owner in the application ends this for good.
- Luck plays a part, so each attacker runs five times, and the numbers are those of the middle run.

A test fails when any of these results gets worse, and another one when people who behave in a similar way are refused: an office behind one address, somebody who writes one sentence in nine ways, a template with sixty names, a new version of the site with new fields.

## Keep them busy

A refusal tells a program to change its approach. The [maze](maze.md) tells it that it is getting somewhere: whoever gave itself away gets an endless site of invented pages, and spends its time and its model's tokens on holes that do not exist.

## What you can do

1. **Say whose session it is.** Without that, Tameng cannot know who owns a record. One header is enough, see [Say whose session it is](integration.md#3-say-whose-session-it-is).
2. **Say when your assistant refuses.** If your application has a chat with a language model, answer a refusal with the header `X-Tameng-Refused: 1`. Tameng removes the header and limits how often somebody may try, whatever they change: ten refusals within about a day are recorded, and from twenty on the next attempts are refused.
3. **Hide a decoy.** `tameng decoy android-app` prints a credential. Put it where a real key would be, in the app or in a script of the site, and never use it. Whoever sends it to your site has taken it from there. Run the command with the same `data_dir` or `TAMENG_SECRET` as the gateway, because the gateway recognises a credential by the secret that made it. In `decoy_paths` you can also name addresses that exist only to be found, such as `/internal/export-v2`.
4. **Look at what your own site reveals.** Tameng reads each new version of your scripts once and tells you about credentials, about source maps, and about functions that suddenly answer without a login. It also notes an address that names itself internal and answers without any credential, an answer that lets a page of another site read it with the login of the visitor, and a session cookie (one named in `session_cookies`) without `HttpOnly`, or without `Secure` on HTTPS. The list is on the Incidents page and at `GET /api/exposures`.
5. **Repair the application.** An attacker with unlimited patience needs one hole. The [attack map](attack-map.md) has the permanent fix for each method.

## What stays out of reach

- An attacker with a fresh address, a fresh account and a clean request each time. Nothing ties them together.
- A record that nobody has opened through Tameng yet has no known owner.
- The analysis of an app or of downloaded code happens on the machine of the attacker. Only the use of what was found can be seen.
- Weak passwords that are tried once on each of many accounts, on a site that answers 200 with its own words for "wrong".
- Hosts without a gateway. On servers, the [platform](platform/rules.md) looks at processes, logins and logs instead.
