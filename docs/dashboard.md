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

Changes are checked, written to `tameng.json` and applied at once. Every setting that can change while Tameng runs is on this page, except the mode, which has its button at the top right, and those of the maze, which are on its own page. This page has your own domains, trusted proxies, the headers that your proxy really sets (for Kong, a load balancer of AWS or Google Cloud, or a login proxy in front of Keycloak, see [step 2 of connecting an application](integration.md#2-tell-visitors-apart)), session cookies, the domains that visitors may register as webhooks, the algorithms of your login tokens, networks exempt from behaviour checks, addresses that answer without a login, parts of the site with strict checks, the puzzle for browsers, the limit for personal data in one answer, the largest request and how much of it is inspected, the answer with an invented file, decoy addresses and the limits for GraphQL. **Exceptions** keep one method quiet in one field, for example for an editor that saves HTML; the [configuration](configuration.md#exceptions) explains them. When the file is managed elsewhere, for example by Kubernetes, or a setting comes from an environment variable, the dashboard says so instead.

## Observe mode

![The bar turns amber while Tameng only observes](images/observing.png)

While observing, results read "Would be refused" and "Would be blocked".
