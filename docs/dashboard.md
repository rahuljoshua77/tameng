# Dashboard

The dashboard runs on `http://127.0.0.1:9797` and is reachable from the same machine only. To use it from another machine, open an SSH tunnel to that port: the dashboard refuses a request whose `Host` is not a loopback name, unless `TAMENG_ADMIN_EXPOSE=yes` is set, as in the container image. Sign in with the token in `admin.token` inside `data_dir`, or with `TAMENG_ADMIN_TOKEN`. `tameng demo` prints it. A sign-in lasts 12 hours, and after ten wrong tokens within a minute further wrong attempts have to wait; the right token always works. To see it with traffic, run `tameng demo -play`.

The pictures show the sample site under attack by the [example scenarios](scenarios.md). All data is invented. They show the earlier versions of some pages, so a menu entry or a field may be missing there.

The bar at the top has the colour of the mode: dark when Tameng blocks, amber when it only observes. The strip under it shows the last hour on every page, one column for each stretch of time, in the colour of the worst thing that happened in it. Press a column to go to the incidents. The menu on the left shows how many incidents are open (red when one is urgent), how many campaigns, blocks and exposures there are.

## Overview

![Overview: totals, requests per second, suspicious requests by outcome, methods, added time, health and the latest decisions](images/overview.png)

- **Suspicious requests** are split by what happened: recorded, delayed, refused or blocked.
- **Time added** is what the inspection costs a request.
- **Health** also counts events read from logs and puzzles sent to browsers.
- The range at the top right is 15 minutes, 1 hour, 6 hours or 24 hours.
- All charts share one crosshair. Use the mouse or the arrow keys, or press **Table** for the numbers.
- The history covers 24 hours and starts empty with each restart. Prometheus is the place for a longer one.

## Incidents

![An incident: the score of each request, the evidence, the priority and the repair](images/incident.png)

Everything one visitor did is one incident. The most urgent is on top.

- **How it was detected** shows the score of each suspicious request against the four limits. Here the first foreign record was only noted, and the next one was refused. **Show address, device and request** adds what [capture](configuration.md#capture-for-follow-up) kept, when it is on. That is decrypted only then, and every look is written to the log.
- **Evidence** lists what was seen, where, and how sure the rule is.
- **Why the priority is …** gives the calculation, so you can check it.
- **Repair the application** names the permanent fix. Tameng buys time, it does not replace the repair.
- **Attack** and **False positive** teach Tameng. A false positive lifts the block and weakens the rules that were wrong.

The search field finds routes, visitors and the code that a refused visitor sees.

### Second opinion

![Two AI models judge the same evidence](images/second-opinion.png)

With the AI panel on, an analyst and a skeptic from different vendors judge the same masked evidence. If they disagree, the decision is yours. [What the models receive](configuration.md#ai) is listed in the configuration. *This picture was taken with a simulated provider, as the model names show.*

## Campaigns

Visitors that belong together although they change their browser, account or address. A campaign collects their incidents and shows how far the attacker has come: reconnaissance, probing, exploitation, impact. **Why it is one attacker** names what ties them: an address that nobody else uses, an account, or a decoy credential that one of them was given and another used. What one of them did counts against the others. A campaign is not extended after 14 days without a sign of it. When three or more visitors turn out to be one attacker who has come as far as an attack, or when one of several has succeeded, [the webhook](integration.md#webhook) says so.

## Blocks

![Active blocks with reason, end and the code the visitor sees](images/blocks.png)

Automatic blocks end by themselves: the first lasts 5 minutes, and for somebody who comes back, the next ones 30 minutes, 2 hours and 24 hours. With a [block list](logs.md#hand-the-blocks-to-a-firewall) they reach your firewall too. You can also block an address or account by hand, for an hour up to 30 days, and allow support staff to open other people's records, for a day up to a year.

## Virtual patches

![A virtual patch that only accepts numbers in a field that was attacked](images/patches.png)

After an attack on a field whose normal content is known, Tameng proposes a patch, or the AI proposes a pattern that is checked first. A patch observes first, then is tried on 25% of visitors, then enforces. It moves on after at least 100 requests and 15 minutes, and then after 300 requests and an hour; on a quiet route a day and 15 requests are enough. Hitting established users from two networks undoes it, and so does hitting other visitors from five networks when that is at least one in fifty of the requests with that field. A patch ends after 14 days unless it is still needed. **Cancel** undoes one by hand.

## Rules

![Rules with the feedback they received](images/rules.png)

Shows how your decisions changed the weight of each rule, and which rules were [limited](architecture.md#avoiding-wrong-blocks) somewhere because they suddenly hit many established users. **Restore** takes a limit away. Below are the state of [your own rule file, address lists](rules.md) and [logs](logs.md), the connection to [other instances](deployment.md#more-than-one-instance), and all rules for published vulnerabilities.

## Protection

![Protection: a switch for the maze and for each module, all of them on](images/protection.png)

A switch for the [maze](maze.md), for each module of the protection and for each rule in it. **All of them are on until you switch them off**, also those that a later version adds. Choose a module to see its rules. A switch applies to the next request, without a restart, and a module asks before it goes off, because nobody notices what is no longer stopped. The menu shows how many modules are off.

| Module | Name | While it is on | While it is off |
|---|---|---|---|
| `sql-injection` | SQL and NoSQL injection | Stops input that is meant to change a query of the database. | Input that changes a query of your database reaches the application. |
| `xss` | Cross-site scripting | Stops scripts that are meant to run in the browser of somebody else. | Scripts that are meant for the browsers of your users reach the application. |
| `code-injection` | Code and command injection | Stops commands, templates, serialized objects and XML that the server would run or resolve. | Commands and code that are meant to run on your server reach the application. |
| `files` | Files and uploads | Stops paths out of the directory and uploads that are programs. | Requests for system files and uploads of web shells reach the application. |
| `server-requests` | Server-side requests and redirects | Stops addresses that make the server fetch something internal, and redirects to other sites. | Addresses of your internal network and redirects to foreign sites reach the application. |
| `manipulated-requests` | Manipulated requests | Stops headers, encodings and spellings that are meant to get around a check. | Forged headers and disguised requests are no longer evidence, which weakens the other modules too. |
| `logins` | Logins and sessions | Stops password guessing and forged tokens, and notes stolen sessions. | Passwords can be guessed without a limit, and forged tokens reach the application. |
| `access` | Records and rights of others | Stops visitors who open the records of others, call functions of administrators or set fields that are not theirs. | Whoever opens the records of others is no longer noticed. |
| `transactions` | Amounts and races | Stops negative and tiny amounts, and the same order many times at once. | Changed amounts and identical orders at the same moment reach the application. |
| `scanners` | Scanners and probing | Stops programs that guess paths and parameters, look for secret files or try one payload after the other. | Programs can search your site for holes undisturbed, and hardly anybody is led into the maze. |
| `scraping` | Scraping and bursts | Slows down visitors who ask too fast, and stops oversized pages of a list. | Nobody is slowed down, and lists can be copied in one piece. |
| `graphql` | GraphQL | Stops questions for the schema, and queries that are too deep or too many at once. | The schema can be read, and expensive queries reach the application. |
| `prompts` | Prompts for language models | Stops a refused prompt that comes back in other words, and notes texts that give orders to a model. | A refused prompt can be tried in as many variations as somebody likes. |
| `leaks` | Leaks in answers | Withholds answers with keys, error details or a web shell, and reports personal data in bulk. | Keys, error details and personal data leave the application unnoticed. |
| `decoys` | Decoys | Stops whoever uses an invented credential or opens an address that exists only to be found. | Decoys give nobody away any more, neither to the blocks nor to the maze. |
| `known` | Published vulnerabilities and your own rules | Stops requests that fit a published vulnerability, a rule of your own or the rate limit of an endpoint. | Exploits of published vulnerabilities reach the application, and your own rules and limits rest. |
| `patches` | Virtual patches | Applies the patches that were made after an attack on a field. | No virtual patch is applied, whatever state it is in. |

What is off finds nothing: it refuses nobody, makes no incident and does not count toward a block. Blocks that exist already stay until they end or you lift them. While Tameng only observes, a module that is on records and refuses nothing.

For one page that gets what looks like an attack, such as an editor that saves HTML, an [exception](configuration.md#exceptions) is the smaller step: it keeps the rest of the site protected.

What you switch is written to the configuration file as [`protection`](configuration.md). Where that file cannot be written, as in a container without one, it is kept in `data_dir` as `protection.json` and applies until the `protection` settings of the configuration change.

## Maze

Switches [the maze](maze.md) on and off and shows who is in it: the threat score of every visitor with what it is made of, how sure Tameng is and what the visitor probably is, the path it took and the invented credentials it saw and used. The rules that lead in have a switch each and can be added, changed and tried against a request that you describe. Parts of the invented company can be left out, and the profile, depth, sensitivity and adaptive mode are set here. The rule log names every time that a rule fitted and what came of it.

## Attack map

![51 methods in four stages, with the number of times each was seen](images/attack-map.png)

All 51 studied methods by stage: 44 are detected, 4 partly, and 3 are out of reach of a gateway. Blue ones were seen here. Choose one to read what the attacker does, how Tameng notices, and how to repair the application. The same content is in the [attack map](attack-map.md).

## Your site

What the site itself gives away: a credential in a script, a source map that anybody can download, a function that answers without a login. Attackers read these before they send anything unusual. Tameng reads each version of your scripts once, and notes a function that answers a visitor without a login after everybody before had one. What it found in the last 30 days stays on the page, and the webhook reports it once. **Plant a decoy** makes a credential for a place of your choice, such as `android-app`; [the same as `tameng decoy`](autonomous-attackers.md#what-you-can-do). Whoever sends it to your site has taken that place apart.

## Connect

![Seven steps to connect an application, with their state](images/connect.png)

The steps to put Tameng in front of an application, with configuration for common servers, gateways such as Kong, and frameworks. There are seven, from sending the traffic through Tameng to the AI panel, and an optional last one for a web server that asks or for logs. The state of each step comes from real traffic, so it shows for example that a proxy is missing from the list. See [Connect an existing application](integration.md). Clouds, Keycloak and other systems that deliver logs are connected on the [platform](integration.md#connect-clouds-identity-services-and-gateways), not here.

## Settings

![Settings that can be changed while Tameng runs](images/settings.png)

Changes are checked, written to `tameng.json` and applied at once. Every setting that can change while Tameng runs is on this page, except the mode, which has its button at the top right, and the switches of the protection and the settings of the maze, which have pages of their own. This page has your own domains, trusted proxies, the headers that your proxy really sets (for Kong, a load balancer of AWS or Google Cloud, or a login proxy in front of Keycloak, see [step 2 of connecting an application](integration.md#2-tell-visitors-apart)), session cookies, the domains that visitors may register as webhooks, the algorithms of your login tokens, networks exempt from behaviour checks, addresses that answer without a login, parts of the site with strict checks, the puzzle for browsers, the limit for personal data in one answer, the largest request and how much of it is inspected, the answer with an invented file, decoy addresses and the limits for GraphQL. **Exceptions** keep one method quiet in one field, for example for an editor that saves HTML; the [configuration](configuration.md#exceptions) explains them. When the file is managed elsewhere, for example by Kubernetes, or a setting comes from an environment variable, the dashboard says so instead.

## Observe mode

![The bar turns amber while Tameng only observes](images/observing.png)

While observing, results read "Would be refused" and "Would be blocked".
