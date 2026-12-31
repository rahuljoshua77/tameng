# Dashboard

The dashboard runs on `http://127.0.0.1:9797` and is reachable from the same machine only. Sign in with the token from `data/admin.token` or `TAMENG_ADMIN_TOKEN`. To see it with traffic, run `tameng demo -play`.

The pictures show the sample site under attack by the [example scenarios](scenarios.md). All data is invented.

The bar at the top has the colour of the mode: dark when Tameng blocks, amber when it only observes.

## Overview

![Overview: totals, requests per second, suspicious requests by outcome, methods, added time, health and the latest decisions](images/overview.png)

- **Suspicious requests** are split by what happened: recorded, delayed, refused or blocked.
- **Time added** is what the inspection costs a request.
- **Health** also counts events read from logs and puzzles sent to browsers.
- All charts share one crosshair. Use the mouse or the arrow keys, or press **Table** for the numbers.
- The history covers 24 hours and starts empty with each restart. Prometheus is the place for a longer one.

## Incidents

![An incident: the score of each request, the evidence, the priority and the repair](images/incident.png)

Everything one visitor did is one incident. The most urgent is on top.

- **How it was detected** shows the score of each suspicious request against the four limits. Here the first foreign record was only noted, and the next one was refused.
- **Evidence** lists what was seen, where, and how sure the rule is.
- **Why the priority is …** gives the calculation, so you can check it.
- **Repair the application** names the permanent fix. Tameng buys time, it does not replace the repair.
- **Attack** and **False positive** teach Tameng. A false positive lifts the block and weakens the rules that were wrong.

The search field finds routes, visitors and the code that a refused visitor sees.

### Second opinion

![Two AI models judge the same evidence](images/second-opinion.png)

With the AI panel on, an analyst and a skeptic from different vendors judge the same masked evidence. If they disagree, the decision is yours. *This picture was taken with a simulated provider, as the model names show.*

## Blocks

![Active blocks with reason, end and the code the visitor sees](images/blocks.png)

Automatic blocks end by themselves. With a [block list](logs.md#hand-the-blocks-to-a-firewall) they reach your firewall too. You can also block an address or account by hand, and allow support staff to open other people's records.

## Virtual patches

![A virtual patch that only accepts numbers in a field that was attacked](images/patches.png)

After an attack on a field whose normal content is known, Tameng proposes a patch. It observes first, then tries it on 25% of visitors, then enforces it. Hitting established users from two networks undoes it.

## Rules

![Rules with the feedback they received](images/rules.png)

Shows how your decisions changed the weight of each rule, and which rules were [limited](architecture.md#avoiding-wrong-blocks) somewhere because they suddenly hit many established users. Below are the state of [your own rule file, address lists](rules.md) and [logs](logs.md), the connection to [other instances](deployment.md#more-than-one-instance), and all rules for published vulnerabilities.

## Attack map

![50 methods in four stages, with the number of times each was seen](images/attack-map.png)

All 50 studied methods by stage. Blue ones were seen here. Choose one to read what the attacker does, how Tameng notices, and how to repair the application. The same content is in the [attack map](attack-map.md).

## Connect

![Seven steps to connect an application, with their state](images/connect.png)

The steps to put Tameng in front of an application, with configuration for common servers, gateways such as Kong, and frameworks. The state of each step comes from real traffic, so it shows for example that a proxy is missing from the list. See [Connect an existing application](integration.md). Clouds, Keycloak and other systems that deliver logs are connected on the [platform](integration.md#connect-clouds-identity-services-and-gateways), not here.

## Settings

![Settings that can be changed while Tameng runs](images/settings.png)

Changes are checked, written to `tameng.json` and applied at once. Every setting that can change while Tameng runs is on this page, except the mode, which has its button at the top right: trusted proxies, the headers that your proxy really sets (for Kong, a load balancer of AWS or Google Cloud, or a login proxy in front of Keycloak, see [step 2 of connecting an application](integration.md#2-tell-visitors-apart)), session cookies, addresses that answer without a login, parts of the site with strict checks, decoy addresses and the limits for GraphQL. **Exceptions** keep one method quiet in one field, for example for an editor that saves HTML; the [configuration](configuration.md#exceptions) explains them. When the file is managed elsewhere, for example by Kubernetes, the dashboard says so instead.

## Observe mode

![The bar turns amber while Tameng only observes](images/observing.png)

While observing, results read "Would be refused" and "Would be blocked".
