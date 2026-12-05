# Secret Santa

A small web app for running a Secret Santa draw with friends, family or a team. It runs on Google Apps Script, so there is nothing to host and no database to set up. It can also be embedded in a Google Site.

Everyone joins with a name and a password. When the draw happens, each person can open their own "tag" with their password to see who they are giving a gift to. Nobody else can see it, **including whoever set the app up**.

## How it works

1. **Join.** Each person enters their name and a password. Their browser turns the password into a key pair and sends only the public half to the server. The password itself never leaves the browser.
2. **Draw.** Anyone can press "Draw names" once enough people have joined (minimum 3). The server shuffles everyone into one big circle (each person gives to the next, the last gives to the first), locks each result with that person's public key, and throws the plain-text result away. Registration closes.
3. **Reveal.** Each person presses Reveal next to their name and types their password. Their browser unlocks their own tag and shows the name.

Because the draw is one circle, nobody gets themselves and there are no two-person swaps.

## How secure is it?

In plain terms:

- **The server never knows who is giving to whom.** It stores names, public keys and locked tags, nothing else. The pairings exist in memory for a fraction of a second during the draw and are never saved, logged or sent anywhere.
- **Not even the person who set it up can peek.** The stored tags can only be opened with each participant's password, and passwords never reach the server. Looking at the script's stored data shows only scrambled text.
- **Tags are all the same size.** Names are padded before locking, so the length of a tag does not hint at the length of the name inside.
- **Only you can open your tag**, as long as nobody else knows your password.
- **The encryption is standard.** Passwords are stretched with scrypt, then used with NaCl "box" encryption (X25519 and XSalsa20-Poly1305), the same building blocks used by well-known tools like libsodium. Each tag is locked with a fresh one-time key.

### Honest limits

- **Your password is the weak spot.** The public keys are visible to anyone who opens the page. Someone could try to guess a weak password offline against them, and a correct guess opens that person's tag. Use a long passphrase, such as four random words, and don't reuse a password from anywhere else. The app requires at least 10 characters but cannot judge quality.
- **There is no password reset.** If someone forgets their password, nobody can open their tag. Start over (see below) or tell them privately.
- **The owner could cheat by changing the code.** The server code is short and readable (`Code.gs`). Someone who owns the script could edit it to record the pairings before the draw. If that matters in your group, see "How to trust this in your group" below.
- **No accounts.** Anyone with the link can join until the draw, under any name, and anyone with the link can press "Draw names". Share the link only with your group and agree on when to draw.
- **It is built for fun, not secrets that matter.** Good for a gift exchange. Don't use it to protect anything sensitive.

## How to trust this in your group

Whoever deploys the app could, in theory, change the code to secretly record the pairings. That is the one thing the encryption cannot prevent, and Apps Script gives no way to prove what code is live. These steps shrink the risk to something a group of friends can live with.

The only moment that matters is **before the draw**. After the draw nobody, including the owner, can recover the pairings, so changing the code afterwards reveals nothing.

**Recommended setup**

1. **A friend deploys it, not the organizer.** One person creates the project from these files and deploys it. If the organizer has no access to the project, they provably cannot peek. Everyone just has to trust that one friend.
2. **Share the code, read-only.** The deployer shares the Apps Script project with everyone as **Viewer** (never Editor, since an editor could change the code and redeploy). The code is also in this repository, which is easier to read and has a public history.
3. **Name an auditor.** A second friend, who is not close to the deployer, gets Editor access so they can see the project's version history and deployments. Two people who don't collude is a good level of assurance for a gift exchange.

**Before the draw, the auditor checks**

- The code in the project matches the code in this repository, file for file.
- `generateAssignments()` in `Code.gs` has no `Logger`, `console` or `MailApp` calls, writes only to `save_('assignments', ...)`, and never stores or returns the pairings in plain text.
- The version history shows no new version after the review, and the live deployment points at the reviewed version (Deploy > Manage deployments).
- The deployment's "Execute as" and "Who has access" settings are as described in Setup.

**On the day**

- Do the draw on a call, right after the check, so there is no time to swap the code in between.
- Everyone checks that the page's tag list now shows a tag next to each name, and each person opens their own tag to confirm it works.

**What this does and doesn't prove**

- Reading the code shows what the project contains *now*. The live link runs a *deployed version*, which can differ from the code in the editor. Only someone with editor access can reliably compare the two, which is why the auditor matters.
- If you want to be sure nobody can cheat, no setup on Apps Script can give you that. Doing it without trusting anyone would need a different design, where every participant's browser adds its own randomness to the draw.

## Setup

1. Go to [script.google.com](https://script.google.com) and create a new project.
2. Add three files with exactly these names and paste in the contents:
   - `Code.gs` (server logic)
   - `Nacl.gs` (a bundled copy of [tweetnacl](https://github.com/dchest/tweetnacl-js), a small encryption library, unmodified apart from one line at the end)
   - `Index.html` (the page)
3. Click **Deploy > New deployment > Web app**.
   - Execute as: **Me**
   - Who has access: **Anyone**
4. Open the web app link and share it with your group. To embed it in a Google Site, use **Insert > Embed** with the same link.

The page loads fonts from Google Fonts and the libsodium library (used for scrypt) from the jsDelivr CDN, so participants need internet access.

## Starting over

Open the project in the Apps Script editor, pick `clearAll` in the function dropdown and press **Run**. This deletes all participants and assignments. It only works for the script owner, so visitors cannot do it from the web page.

## Notes

- Group size: tested up to dozens of people. Data is stored in Apps Script's Script Properties, which is split into chunks automatically.
- The backup button downloads names and locked tags only. Nobody can read the draw from that file.
- Random numbers on the server come from `Utilities.getUuid()`, which Apps Script backs with a secure random generator.
