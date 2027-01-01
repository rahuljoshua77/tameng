# Waiting room and sign-in

Two pages that the gateway shows by itself, before the application is asked at all. Both work without JavaScript, and nothing in them can run.

## Waiting room

An application often breaks down before it slows down. The waiting room lets a fixed number of visitors in, and the others see their place in the queue. The page looks again every 15 seconds and opens the site when it is their turn, in the order in which they came.

```json
{ "mode": "enforce", "waiting_room": { "active": 2000, "idle_minutes": 10, "paths": ["/"] } }
```

| Key | Default | Meaning |
|---|---|---|
| `active` | `0` | Visitors on the site at once; `0` for no waiting room |
| `idle_minutes` | `10` | A place is free again when its visitor has done nothing for so long |
| `paths` | `["/"]` | Parts of the site that need a place, and everything below them, for example only `/checkout` |
| `message` | a sentence in English | Shown above the place in the queue; at most 500 characters |

`active` can be `0` to `1000000` and `idle_minutes` `1` to `240`. A path starts with `/` and has none of `? # * ; % \`.

- A visitor is recognised by the cookie `tameng_place`, which the application never sees. One place serves three addresses or browsers, for people on the move.
- One address gets at most five places, or a tenth of all, so nobody can fill the room from one machine. A large network of machines can, as it could without a waiting room: use a CDN against that.
- Programs that ask for data pass while there is room, and get `503` with `Retry-After` when there is none. If an app uses the same address, name only the paths of pages. Scripts, styles, images, fonts and source maps are let through even then, when somebody asks for them with `GET` or `HEAD`.
- Networks in `allow_networks` and verified search engines never wait. In observe mode nobody does.
- The places live in memory. After a restart everybody enters again, in the order in which they ask. Several instances count for themselves, so divide the number between them.

## Sign-in

A second door for parts of the site that only a few should reach, such as the pages of administrators, an old application without a login, or a test site. It does not replace the login of the application.

```sh
tameng hash-password          # asks for the password and prints what to write below
```

The password has 12 to 256 characters, and it is visible on the screen while you type. It is read from the input, so it stays out of the history of the shell.

```json
{ "sign_in": { "paths": ["/admin"], "hours": 12,
    "users": [{ "name": "alice", "password": "pbkdf2-sha256$600000$..." }] } }
```

| Key | Default | Meaning |
|---|---|---|
| `paths` | none | Parts of the site, and everything below them, that need a name. Without any, there is no sign-in |
| `users` | none | `name` of up to 60 letters, digits and `. _ @ + -`, not used twice (capitals do not count), and `password` as `tameng hash-password` prints it. A password in plain text is refused |
| `hours` | `12` | Until somebody has to sign in again; `1` to `720` |

- The path is protected in every spelling that an application might accept: other letters, encoded characters, `..`, `//`, `;x=1`, dots and blanks at the end.
- It holds in observe mode as well. Requests are inspected before and after somebody has signed in.
- The application gets the name in `X-Tameng-User`. A visitor cannot send this header.
- After 10 attempts within 15 minutes without success an address has to wait, and after 50 for one name everybody who has never signed in as that name. The owner can go on signing in from their own browser.
- The gateway keeps the page at `/_tameng/sign-in` and the cookie `tameng_user`. A new password ends all sessions of the old one. `POST /_tameng/sign-out` ends one session. Both only take a form from the same site.
- There is no second factor and no directory of users. Where you need those, put a login proxy in front and name it in `trusted_proxies`.
- It needs the gateway in front of the application. A web server that only [asks](integration.md#or-let-your-web-server-ask) cannot show the page.
