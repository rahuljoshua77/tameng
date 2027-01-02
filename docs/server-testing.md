# Test on a server of your own

Tameng can be built, tested and looked at on a small Linux server instead of your own computer. That is useful when an antivirus on your computer takes the attacks in the tests for real ones, and to see a change in the browser before it is merged. Two processors, 2 GB of memory with some swap and 5 GB of free disk are enough.

Nothing here has to be reachable from outside: everything listens on `127.0.0.1`, and your browser gets there through SSH. Do not run it in the folder of an installation that is in use.

## Get the code

The server needs `git`, `make`, `gcc`, Go as in [Contributing](../CONTRIBUTING.md#setup) and Node. Use a folder of its own, and name the branch that you want to test:

```sh
git clone --branch main https://github.com/rahuljoshua77/tameng.git tameng-test
cd tameng-test
```

## Run the tests

```sh
./scripts/check.sh quick   # format, build, vet, dashboards and rules
./scripts/check.sh         # the same, all tests and the evaluation
```

Each step prints `PASS` or `FAIL`, and the full output is in `bin/check/`. All tests take about four minutes on two processors. `./scripts/check.sh race` adds the race detector. What the CI does beyond that is in [Contributing](../CONTRIBUTING.md#setup).

## Look at it in your browser

On the server, start the sample site with visitors and attacks:

```sh
./bin/tameng demo -play
```

It prints the token for the dashboard, and the addresses on which it listens. On your computer, open a tunnel to the dashboard, with the name of your server, and keep it open:

```sh
ssh -N -L 9797:127.0.0.1:9797 ubuntu@server.example.com
```

Then open `http://127.0.0.1:9797` and sign in with the token. If the demo printed another port for the dashboard, because 9797 was in use, put that one in the place of both. Ctrl+C on the server stops the demo and deletes its data.

## Check the switches by hand

Open **Protection**. The [dashboard guide](dashboard.md#protection) says what each module does.

| Do this | Then |
|---|---|
| Open the page | The maze and all 17 modules are ON |
| Press the switch of a module | It asks first and says what will no longer be stopped. **Cancel** leaves it on |
| Switch it off | The menu shows how many modules are off, and its attacks reach the application from the next request on |
| Choose the module, and switch it on there | It is on at once, without a question |
| Take the mark from one rule | Only that rule is off. **Switch all on** brings it back |
| Switch the maze off | Whoever gives itself away is refused instead of led in |
| Restart Tameng with a configuration file | The switches are as you left them |

To send an attack yourself, ask the gateway on the server. The demo takes `X-Forwarded-For` for the address of the visitor, so a new address each time keeps one refusal from influencing the next:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 198.51.100.7' -A 'Mozilla/5.0' \
  'http://127.0.0.1:8080/search?q=1%27%20OR%201%3D1--%20'
```

It prints `403` while **SQL and NoSQL injection** is on, and `200` while it is off.

## Check the switches by program

`scripts/browser-test.mjs` does the same in Chromium, without a screen, against a gateway of its own. It needs Node 20 or newer and [Playwright](https://playwright.dev), which is not part of Tameng and belongs in another folder:

```sh
mkdir -p ~/playwright && (cd ~/playwright && npm install playwright && npx playwright install --with-deps chromium)
PLAYWRIGHT=~/playwright node scripts/browser-test.mjs bin/pictures
```

It prints one line for each check and `all passed` at the end, after less than a minute. The pictures it takes are in `bin/pictures`.

## Afterwards

Stop the demo and delete the folder. If you gave somebody the password of the server for the test, change it; a [key for SSH](https://man.openbsd.org/ssh-keygen) for each person is better than a password that several know.
